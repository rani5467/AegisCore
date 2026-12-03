"""P49: Persistent Security Memory Service for AegisCore.

Provides cross-mission memory, target profiling, test ledger tracking,
and multi-signal finding deduplication for autonomous penetration testing.

Security & Trust Rules:
1. Target isolation: memory is strictly partitioned by canonical target origin.
2. Trusted validation only: only signed records from registered validators
   (VALIDATOR_REGISTRY) can transition a finding to CONFIRMED.
3. Secret redaction: zero raw credentials, hashes, tokens, or private secrets
   in persistent records or shareable memory summaries.
4. Transactional integrity: DB updates are committed atomically or rolled back.
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import re
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.secret_redaction import (
    deep_redact,
    is_sensitive_key,
    redact_all_credentials,
)
from app.db.models import FindingMemory, TargetProfile, TestLedger
from app.db.session import SessionLocal

logger = logging.getLogger(__name__)

# Known vulnerability families for coverage tracking
KNOWN_VULNERABILITY_FAMILIES = (
    "sql_injection",
    "web_authentication",
    "web_authorization",
    "idor",
    "xss",
    "sensitive_data_exposure",
    "web_file_access",
    "security_misconfiguration",
    "ssrf",
    "unvalidated_redirect",
)


class TargetCoverageMatrix:
    """Multi-dimensional attack-surface and vulnerability coverage tracker.

    Tracks assessment progress across:
    1. Discovered endpoints and HTTP methods.
    2. Request parameters and application input surfaces.
    3. Authentication and authorization boundaries (anonymous, authenticated_user, admin).
    4. Distinct vulnerability categories and applicable validator families.
    5. Candidate test status (CONFIRMED, REJECTED, INCONCLUSIVE, UNTESTED).
    """

    def __init__(self, target_origin: str = ""):
        self.target_origin = canonical_origin(target_origin)
        self.surfaces: Dict[str, Dict[str, Any]] = {}
        self.vulnerability_classes: Dict[str, Dict[str, Any]] = {
            fam: {
                "applicable_validators": [fam],
                "confirmed": 0,
                "rejected": 0,
                "inconclusive": 0,
                "tested_endpoints": [],
            }
            for fam in KNOWN_VULNERABILITY_FAMILIES
        }

    def record_surface(
        self,
        endpoint: str,
        method: str = "GET",
        parameters: Optional[List[str]] = None,
        auth_boundary: str = "anonymous",
    ) -> None:
        ep = normalize_endpoint_path(endpoint)
        if ep not in self.surfaces:
            self.surfaces[ep] = {
                "endpoint": ep,
                "methods": [],
                "parameters": [],
                "auth_boundary": auth_boundary or "anonymous",
                "tested_categories": {},
            }
        rec = self.surfaces[ep]
        meth = (method or "GET").upper().strip()
        if meth not in rec["methods"]:
            rec["methods"].append(meth)
        if parameters:
            for p in parameters:
                p_clean = str(p).strip()
                if p_clean and p_clean not in rec["parameters"]:
                    rec["parameters"].append(p_clean)
        if auth_boundary and rec.get("auth_boundary") == "anonymous" and auth_boundary != "anonymous":
            rec["auth_boundary"] = auth_boundary

    def record_candidate(
        self,
        endpoint: str,
        category: str,
        status: str = "UNTESTED",
        method: str = "GET",
    ) -> None:
        ep = normalize_endpoint_path(endpoint)
        self.record_surface(ep, method=method)
        rec = self.surfaces[ep]
        cat = (category or "").lower().strip()
        if cat and cat not in rec["tested_categories"]:
            rec["tested_categories"][cat] = status.upper()

    def record_test_outcome(
        self,
        endpoint: str,
        category: str,
        outcome: str,
        method: str = "GET",
    ) -> None:
        ep = normalize_endpoint_path(endpoint)
        self.record_surface(ep, method=method)
        cat = (category or "").lower().strip()
        out = (outcome or "ATTEMPTED").upper().strip()
        self.surfaces[ep]["tested_categories"][cat] = out

        if cat in self.vulnerability_classes:
            vc = self.vulnerability_classes[cat]
            if ep not in vc["tested_endpoints"]:
                vc["tested_endpoints"].append(ep)
            if out == "CONFIRMED":
                vc["confirmed"] = vc.get("confirmed", 0) + 1
            elif out in ("REJECTED", "NEGATIVE", "REFUTED"):
                vc["rejected"] = vc.get("rejected", 0) + 1
            elif out in ("INCONCLUSIVE", "TIMEOUT", "ERROR"):
                vc["inconclusive"] = vc.get("inconclusive", 0) + 1

    def get_uncovered_surfaces(self) -> List[Dict[str, Any]]:
        """Surfaces that have not yet had any confirmed finding."""
        uncovered = []
        for ep, s in self.surfaces.items():
            confirmed_cats = [c for c, st in s.get("tested_categories", {}).items() if st == "CONFIRMED"]
            if not confirmed_cats:
                uncovered.append(s)
        return uncovered

    def get_untested_vulnerability_classes(self) -> List[str]:
        """Vulnerability classes with zero tested endpoints."""
        return [
            fam for fam, data in self.vulnerability_classes.items()
            if not data.get("tested_endpoints")
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_origin": self.target_origin,
            "surfaces": self.surfaces,
            "vulnerability_classes": self.vulnerability_classes,
            "total_surfaces": len(self.surfaces),
            "uncovered_surfaces_count": len(self.get_uncovered_surfaces()),
            "untested_families": self.get_untested_vulnerability_classes(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], target_origin: str = "") -> "TargetCoverageMatrix":
        matrix = cls(target_origin or (data.get("target_origin", "") if isinstance(data, dict) else ""))
        if not isinstance(data, dict):
            return matrix
        if "surfaces" in data and isinstance(data["surfaces"], dict):
            matrix.surfaces = data["surfaces"]
        if "vulnerability_classes" in data and isinstance(data["vulnerability_classes"], dict):
            matrix.vulnerability_classes = data["vulnerability_classes"]
        return matrix

    def render_matrix_summary(self) -> str:
        lines = [
            f"=== TARGET COVERAGE MATRIX [{self.target_origin or 'GLOBAL'}] ===",
            f"Total Discovered Surfaces: {len(self.surfaces)}",
        ]
        auth_counts = {"anonymous": 0, "authenticated_user": 0, "admin": 0}
        for s in self.surfaces.values():
            ab = s.get("auth_boundary", "anonymous")
            auth_counts[ab] = auth_counts.get(ab, 0) + 1
        lines.append(
            f"Trust Boundaries: {auth_counts.get('anonymous', 0)} Anonymous, "
            f"{auth_counts.get('authenticated_user', 0)} Authenticated User, "
            f"{auth_counts.get('admin', 0)} Admin"
        )
        lines.append("Vulnerability Class Progress:")
        for fam, v in sorted(self.vulnerability_classes.items()):
            c_cnt = v.get("confirmed", 0)
            r_cnt = v.get("rejected", 0)
            i_cnt = v.get("inconclusive", 0)
            t_cnt = len(v.get("tested_endpoints", []))
            status_tag = f"CONFIRMED ({c_cnt})" if c_cnt > 0 else (f"TESTED ({t_cnt})" if t_cnt > 0 else "UNTESTED")
            lines.append(f"  - {fam:<25}: {status_tag:<16} [rej={r_cnt}, inc={i_cnt}]")
        uncovered = self.get_uncovered_surfaces()
        lines.append(f"Uncovered Surfaces ({len(uncovered)}):")
        for u in uncovered[:8]:
            m = ",".join(u.get("methods", ["GET"]))
            lines.append(f"  * {m} {u.get('endpoint')} (boundary: {u.get('auth_boundary')})")
        if len(uncovered) > 8:
            lines.append(f"  ... and {len(uncovered) - 8} more uncovered surfaces")
        lines.append("==========================================")
        return "\n".join(lines)


def canonical_origin(url_or_target: str) -> str:
    """Normalize a target URL or host:port into a canonical scheme+host:port origin.

    Examples:
        "http://127.0.0.1:3000/rest/user/login" -> "http://127.0.0.1:3000"
        "127.0.0.1:3000" -> "http://127.0.0.1:3000"
        "https://example.com:443/app" -> "https://example.com"
    """
    if not url_or_target:
        return ""
    s = str(url_or_target).strip()
    if not s:
        return ""
    if not s.startswith("http://") and not s.startswith("https://"):
        s = f"http://{s}"
    try:
        parts = urlsplit(s)
        scheme = parts.scheme.lower()
        host = parts.hostname.lower() if parts.hostname else "127.0.0.1"
        port = parts.port
        if port is None:
            port = 443 if scheme == "https" else 80
        # Omit default ports from origin
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            netloc = host
        else:
            netloc = f"{host}:{port}"
        return urlunsplit((scheme, netloc, "", "", ""))
    except Exception:
        return s.split("/")[0]


def normalize_endpoint_path(endpoint_or_url: str) -> str:
    """Extract and normalize a path component (with leading slash, no query/hash)."""
    if not endpoint_or_url:
        return "/"
    s = str(endpoint_or_url).strip()
    try:
        if s.startswith("http://") or s.startswith("https://"):
            parts = urlsplit(s)
            path = parts.path
        else:
            path = s.split("?")[0].split("#")[0]
        if not path.startswith("/"):
            path = f"/{path}"
        # Collapse multiple slashes
        path = re.sub(r"/+", "/", path)
        return path or "/"
    except Exception:
        return "/"


def compute_target_fingerprint(
    origin: str,
    headers: Optional[Dict[str, str]] = None,
    body_sample: Optional[str] = None,
    container_image_digest: Optional[str] = None,
    code_revision: Optional[str] = None,
) -> str:
    """Compute a stable hash identifying the application version / environment state.

    Prioritizes reliable application version numbers and container image digests.
    Ordinary container restarts without version changes do not falsely alter the fingerprint.
    """
    canon = canonical_origin(origin)
    components = [canon]

    if container_image_digest:
        components.append(f"img:{container_image_digest.strip()}")
    if code_revision:
        components.append(f"rev:{code_revision.strip()}")

    has_app_version = False
    if body_sample:
        # Match application version if present, e.g. "6.2.0-SNAPSHOT" or {"version":"20.2.0"}
        m_ver = re.search(r'\"version\"\s*:\s*\"([^\"]+)\"', body_sample)
        if m_ver:
            components.append(f"ver:{m_ver.group(1)}")
            has_app_version = True
        else:
            components.append(f"body:{hashlib.sha256(body_sample[:1024].encode()).hexdigest()[:16]}")

    if headers:
        for k in sorted(headers.keys()):
            k_low = k.lower()
            if has_app_version:
                if k_low in ("server", "x-powered-by", "x-recruiting"):
                    components.append(f"{k_low}:{headers[k]}")
            else:
                if k_low in ("server", "x-powered-by", "etag", "x-recruiting", "last-modified"):
                    components.append(f"{k_low}:{headers[k]}")

    raw = "|".join(components)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def compute_finding_fingerprint(
    target_origin: str,
    category: str,
    normalized_endpoint: str,
    http_method: str = "GET",
    parameter: Optional[str] = None,
    root_cause_signature: Optional[str] = None,
) -> str:
    """Multi-signal fingerprint for a validated vulnerability.

    Prevents merging distinct vulnerabilities on the same route, while
    deduplicating identical flaws regardless of candidate ID or title phrasing.
    """
    origin = canonical_origin(target_origin)
    cat = (category or "vulnerability").lower().strip()
    ep = normalize_endpoint_path(normalized_endpoint)
    meth = (http_method or "GET").upper().strip()
    param = (parameter or "").lower().strip()
    rc = (root_cause_signature or "").lower().strip()

    seed = f"{origin}|{cat}|{meth}|{ep}|{param}|{rc}"
    return f"ff-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:16]}"


def compute_test_signature(
    http_method: str,
    normalized_endpoint: str,
    vulnerability_family: str,
    validator_family: str,
    payload_signature: str = "",
    parameter: str = "",
    role_context: str = "",
    auth_state: str = "",
) -> str:
    """Compute deterministic test signature for test ledger and deduplication.

    Distinguishes materially different parameters, roles, authentication states,
    and test preconditions while preserving backwards compatibility.
    """
    meth = (http_method or "GET").upper().strip()
    ep = normalize_endpoint_path(normalized_endpoint)
    fam = (vulnerability_family or "generic").lower().strip()
    val = (validator_family or "probe").lower().strip()
    parts = [meth, ep, fam, val]
    if payload_signature:
        parts.append(f"payload:{payload_signature.strip()}")
    if parameter:
        parts.append(f"param:{parameter.strip().lower()}")
    if role_context:
        parts.append(f"role:{role_context.strip().lower()}")
    if auth_state:
        parts.append(f"auth:{auth_state.strip().lower()}")
    return "|".join(parts)


def _resolve_workspace_id(workspace_id: Optional[str] = None) -> str:
    """Resolve and validate the workspace_id for persistent security memory operations.

    Security Invariants:
        - Requires an active, validated TenantContext with a non-empty workspace_id.
        - Rejects missing, expired/invalid, or workspace-less contexts (never falls back
          to LEGACY_WS_ID).
        - If an explicit workspace_id is supplied, it must match ctx.workspace_id exactly.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for security memory access"
        )

    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for security memory access"
        )

    ctx_ws = getattr(ctx, "workspace_id", None)
    if not ctx_ws or not isinstance(ctx_ws, str) or not ctx_ws.strip():
        raise ValueError(
            "TENANT_WORKSPACE_REQUIRED: Active TenantContext must include a valid workspace_id for security memory access"
        )

    clean_ctx_ws = ctx_ws.strip()
    if workspace_id is not None:
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise ValueError(
                "TENANT_WORKSPACE_MISMATCH: Explicit workspace_id cannot be empty when TenantContext is active"
            )
        if workspace_id.strip() != clean_ctx_ws:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit workspace_id ({workspace_id.strip()}) does not match active TenantContext workspace ({clean_ctx_ws})"
            )

    return clean_ctx_ws


def _assert_profile_workspace(db: Any, profile_id: str, workspace_id: str) -> None:
    """Verify that an existing TargetProfile belongs to the resolved workspace."""
    row = (
        db.query(TargetProfile.id, TargetProfile.workspace_id)
        .filter(TargetProfile.id == profile_id)
        .first()
    )
    if row is not None and row.workspace_id != workspace_id:
        raise ValueError(
            f"CROSS_TENANT_DENIED: TargetProfile '{profile_id}' does not belong to workspace '{workspace_id}'"
        )


def get_or_create_target_profile(
    db: Any,
    origin: str,
    fingerprint: str = "",
    scope_policy_id: str = "default",
    workspace_id: Optional[str] = None,
) -> Tuple[TargetProfile, bool]:
    """Retrieve or create TargetProfile strictly scoped to the active workspace.

    Returns (profile, is_fingerprint_changed).
    """
    eff_ws_id = _resolve_workspace_id(workspace_id)
    canon = canonical_origin(origin)
    profile = (
        db.query(TargetProfile)
        .filter(
            TargetProfile.workspace_id == eff_ws_id,
            TargetProfile.target_origin == canon,
        )
        .first()
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    is_changed = False

    if profile is None:
        profile_id = f"tp-{uuid.uuid4().hex[:12]}"
        profile = TargetProfile(
            id=profile_id,
            workspace_id=eff_ws_id,
            target_origin=canon,
            scope_policy_id=scope_policy_id,
            version_fingerprint=fingerprint,
            first_assessed_at=now,
            last_assessed_at=now,
            mission_history=[],
            coverage_summary={
                "surfaces_discovered": [],
                "surfaces_tested": [],
                "families_tested": [],
                "findings_count": 0,
            },
            updated_at=now,
        )
        db.add(profile)
        db.flush()
    else:
        if fingerprint and profile.version_fingerprint and profile.version_fingerprint != fingerprint:
            is_changed = True
            logger.info(
                "Target version change detected for %s (old=%s, new=%s). Triggering reassessment policy.",
                canon,
                profile.version_fingerprint,
                fingerprint,
            )
            profile.version_fingerprint = fingerprint
        elif fingerprint and not profile.version_fingerprint:
            profile.version_fingerprint = fingerprint

        profile.last_assessed_at = now
        profile.updated_at = now
        db.flush()

    return profile, is_changed


def load_target_memory(
    target: str,
    db: Optional[Any] = None,
    fingerprint: str = "",
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Load target memory context before mission planning, strictly scoped by workspace.

    Returns full context including confirmed findings, skipped duplicate test signatures,
    tested surfaces, and a sanitized startup summary report.
    """
    eff_ws_id = _resolve_workspace_id(workspace_id)
    canon = canonical_origin(target)
    own_session = False
    if db is None:
        db = SessionLocal()
        own_session = True

    try:
        profile, is_changed = get_or_create_target_profile(
            db, canon, fingerprint=fingerprint, workspace_id=eff_ws_id
        )

        # Retrieve confirmed findings scoped to active workspace
        findings_rows = (
            db.query(FindingMemory)
            .filter(
                FindingMemory.workspace_id == eff_ws_id,
                FindingMemory.target_origin == canon,
            )
            .all()
        )

        # Retrieve test ledger scoped to active workspace
        ledger_rows = (
            db.query(TestLedger)
            .filter(
                TestLedger.workspace_id == eff_ws_id,
                TestLedger.target_origin == canon,
            )
            .all()
        )

        confirmed_findings = []
        finding_fingerprints = set()
        skipped_test_signatures = set()
        retest_test_signatures = set()
        tested_surfaces = set()
        tested_families = set()

        for f in findings_rows:
            f_dict = {
                "id": f.id,
                "title": redact_all_credentials(f.title),
                "category": f.category,
                "cwe_id": f.cwe_id,
                "normalized_endpoint": f.normalized_endpoint,
                "http_method": f.http_method,
                "affected_parameter": f.affected_parameter,
                "root_cause_signature": f.root_cause_signature,
                "severity": f.severity,
                "impact": redact_all_credentials(f.impact or ""),
                "status": f.status,
                "validator_id": f.validator_id,
                "validation_record_id": f.validation_record_id,
                "evidence_refs": f.evidence_refs or [],
                "baseline_evidence_id": f.baseline_evidence_id,
                "tested_evidence_id": f.tested_evidence_id,
                "finding_fingerprint": f.finding_fingerprint,
                "first_observed_at": f.first_observed_at.isoformat() if f.first_observed_at else None,
                "last_observed_at": f.last_observed_at.isoformat() if f.last_observed_at else None,
                "retest_policy": f.retest_policy,
            }
            confirmed_findings.append(f_dict)
            finding_fingerprints.add(f.finding_fingerprint)
            tested_surfaces.add(f.normalized_endpoint)
            tested_families.add(f.category)

            # Test signature for this confirmed finding
            sig = compute_test_signature(
                f.http_method,
                f.normalized_endpoint,
                f.category,
                f.validator_id,
            )
            if is_changed or f.status == "needs_retest":
                retest_test_signatures.add(sig)
            else:
                skipped_test_signatures.add(sig)

        test_ledger = {}
        for l in ledger_rows:
            test_ledger[l.test_signature] = {
                "test_signature": l.test_signature,
                "normalized_endpoint": l.normalized_endpoint,
                "http_method": l.http_method,
                "vulnerability_family": l.vulnerability_family,
                "validator_family": l.validator_family,
                "status": l.status,
                "attempt_count": l.attempt_count,
                "last_attempt_at": l.last_attempt_at.isoformat() if l.last_attempt_at else None,
                "terminal_outcome": l.terminal_outcome,
                "reason": l.reason,
            }
            tested_surfaces.add(l.normalized_endpoint)
            tested_families.add(l.vulnerability_family)
            if l.status == "CONFIRMED" and not is_changed:
                skipped_test_signatures.add(l.test_signature)

        untested_families = [fam for fam in KNOWN_VULNERABILITY_FAMILIES if fam not in tested_families]

        # Reconstruct and populate TargetCoverageMatrix
        matrix = TargetCoverageMatrix.from_dict(profile.coverage_summary or {}, canon)
        for cf in confirmed_findings:
            matrix.record_test_outcome(
                cf["normalized_endpoint"],
                cf["category"],
                outcome="CONFIRMED",
                method=cf["http_method"],
            )
        for sig, l in test_ledger.items():
            matrix.record_test_outcome(
                l["normalized_endpoint"],
                l["vulnerability_family"],
                outcome=l["status"],
                method=l["http_method"],
            )

        # Generate sanitized startup summary
        startup_lines = [
            f"=== TARGET SECURITY MEMORY [{canon}] ===",
            f"Profile ID: {profile.id}",
            f"Target Fingerprint: {profile.version_fingerprint or 'initial'}",
            f"Version Change Flag: {'YES (reassessment eligible)' if is_changed else 'NO (stable)'}",
            f"Confirmed Findings: {len(confirmed_findings)}",
        ]
        for cf in confirmed_findings:
            startup_lines.append(
                f"  - [{cf['status'].upper()}] {cf['category']} on {cf['http_method']} {cf['normalized_endpoint']} (ID: {cf['id']})"
            )
        startup_lines.append(f"Duplicate Test Signatures to Skip: {len(skipped_test_signatures)}")
        for sig in sorted(skipped_test_signatures):
            startup_lines.append(f"  * SKIP: {sig}")
        if retest_test_signatures:
            startup_lines.append(f"Test Signatures Requiring Re-Assessment: {len(retest_test_signatures)}")
            for sig in sorted(retest_test_signatures):
                startup_lines.append(f"  * RETEST: {sig}")
        startup_lines.append(f"Untested Vulnerability Families: {', '.join(untested_families) or 'None'}")
        startup_lines.append("")
        startup_lines.append(matrix.render_matrix_summary())
        startup_lines.append("==========================================")
        startup_summary = "\n".join(startup_lines)

        db.commit()

        return {
            "target_profile_id": profile.id,
            "target_origin": canon,
            "target_fingerprint": profile.version_fingerprint,
            "is_fingerprint_changed": is_changed,
            "confirmed_findings": confirmed_findings,
            "finding_fingerprints": finding_fingerprints,
            "test_ledger": test_ledger,
            "skipped_test_signatures": skipped_test_signatures,
            "retest_test_signatures": retest_test_signatures,
            "tested_surfaces": tested_surfaces,
            "untested_families": untested_families,
            "coverage_matrix": matrix.to_dict(),
            "coverage_matrix_summary": matrix.render_matrix_summary(),
            "startup_summary": startup_summary,
        }
    except Exception:
        db.rollback()
        logger.error("Failed to load target security memory for %s", canon, exc_info=True)
        return {
            "target_profile_id": "",
            "target_origin": canon,
            "target_fingerprint": "",
            "is_fingerprint_changed": False,
            "confirmed_findings": [],
            "finding_fingerprints": set(),
            "test_ledger": {},
            "skipped_test_signatures": set(),
            "retest_test_signatures": set(),
            "tested_surfaces": set(),
            "untested_families": list(KNOWN_VULNERABILITY_FAMILIES),
            "startup_summary": f"=== TARGET MEMORY [{canon}] (uninitialized) ===",
        }
    finally:
        if own_session:
            db.close()


def record_test_attempt(
    db: Any,
    profile_id: str,
    target_origin: str,
    test_signature: str,
    normalized_endpoint: str,
    http_method: str,
    vulnerability_family: str,
    validator_family: str,
    status: str,
    mission_id: str,
    terminal_outcome: str = "",
    reason: str = "",
    evidence_refs: Optional[List[str]] = None,
    fingerprint: str = "",
    workspace_id: Optional[str] = None,
) -> Optional[TestLedger]:
    """Record or update a test attempt in the persistent test ledger for the active workspace."""
    eff_ws_id = _resolve_workspace_id(workspace_id)
    _assert_profile_workspace(db, profile_id, eff_ws_id)
    canon = canonical_origin(target_origin)
    ep = normalize_endpoint_path(normalized_endpoint)
    meth = (http_method or "GET").upper()
    now = datetime.datetime.now(datetime.timezone.utc)
    evs = list(evidence_refs or [])

    try:
        row = (
            db.query(TestLedger)
            .filter(
                TestLedger.workspace_id == eff_ws_id,
                TestLedger.target_profile_id == profile_id,
                TestLedger.test_signature == test_signature,
            )
            .first()
        )
        if row is None:
            row_id = f"tl-{uuid.uuid4().hex[:12]}"
            row = TestLedger(
                id=row_id,
                workspace_id=eff_ws_id,
                target_profile_id=profile_id,
                target_origin=canon,
                test_signature=test_signature,
                normalized_endpoint=ep,
                http_method=meth,
                vulnerability_family=vulnerability_family,
                validator_family=validator_family,
                status=status,
                evidence_refs=evs,
                mission_id=mission_id,
                attempt_count=1,
                last_attempt_at=now,
                terminal_outcome=terminal_outcome,
                reason=reason,
                target_fingerprint=fingerprint,
            )
            db.add(row)
        else:
            row.attempt_count = (row.attempt_count or 1) + 1
            row.status = status
            row.last_attempt_at = now
            row.mission_id = mission_id
            row.terminal_outcome = terminal_outcome
            row.reason = reason
            # Merge evidence refs
            existing_ev = set(row.evidence_refs or [])
            existing_ev.update(evs)
            row.evidence_refs = sorted(existing_ev)
            if fingerprint:
                row.target_fingerprint = fingerprint

        db.flush()
        return row
    except Exception:
        logger.error("Failed to record test attempt %s", test_signature, exc_info=True)
        return None


def save_confirmed_finding(
    db: Any,
    profile_id: str,
    target_origin: str,
    finding_data: Dict[str, Any],
    validator_record: Dict[str, Any],
    mission_id: str,
    run_id: str = "",
    target_fingerprint: str = "",
    workspace_id: Optional[str] = None,
) -> Optional[FindingMemory]:
    """Persist a confirmed finding with cryptographically verified validator provenance.

    Trust requirement: Only registered, signed validator records can persist CONFIRMED memory.
    """
    eff_ws_id = _resolve_workspace_id(workspace_id)
    from app.nexus.validation import VALIDATOR_REGISTRY, verify_record_signature

    validator_id = validator_record.get("validator_id") or finding_data.get("validator_id")
    if not validator_id or validator_id not in VALIDATOR_REGISTRY:
        logger.warning(
            "Rejected saving finding memory: validator_id '%s' is not in VALIDATOR_REGISTRY.",
            validator_id,
        )
        return None

    if not verify_record_signature(validator_record):
        logger.warning(
            "Rejected saving finding memory: validator record signature verification failed."
        )
        return None

    _assert_profile_workspace(db, profile_id, eff_ws_id)
    canon = canonical_origin(target_origin)
    ep = normalize_endpoint_path(
        finding_data.get("normalized_endpoint")
        or finding_data.get("affected_asset")
        or validator_record.get("target")
        or "/"
    )
    meth_val = finding_data.get("http_method") or validator_record.get("method")
    if not meth_val:
        meth_val = "POST" if ("login" in ep.lower() or "auth" in ep.lower() or validator_id == "auth_bypass_probe") else "GET"
    meth = str(meth_val).upper()
    cat = str(finding_data.get("category") or validator_record.get("category") or "vulnerability")
    param = finding_data.get("affected_parameter") or validator_record.get("parameter")
    rc = finding_data.get("root_cause_signature") or validator_record.get("root_cause_signature")

    fp = compute_finding_fingerprint(canon, cat, ep, meth, param, rc)
    now = datetime.datetime.now(datetime.timezone.utc)

    # Redact secret material before persistence
    clean_title = redact_all_credentials(finding_data.get("title") or f"Confirmed {cat} on {ep}")
    clean_impact = redact_all_credentials(finding_data.get("impact") or "Evidence-verified vulnerability")

    # Collect evidence references
    ev_refs = set(finding_data.get("evidence_refs") or [])
    ev_refs.update(validator_record.get("evidence_ids") or [])
    clean_ev_refs = sorted(ev_refs)

    v_rec_id = validator_record.get("record_id") or validator_record.get("execution_id") or f"vr-{uuid.uuid4().hex[:8]}"

    try:
        row = (
            db.query(FindingMemory)
            .filter(
                FindingMemory.workspace_id == eff_ws_id,
                FindingMemory.finding_fingerprint == fp,
            )
            .first()
        )
        if row is None:
            f_id = f"fm-{uuid.uuid4().hex[:12]}"
            row = FindingMemory(
                id=f_id,
                workspace_id=eff_ws_id,
                target_profile_id=profile_id,
                target_origin=canon,
                finding_fingerprint=fp,
                title=clean_title,
                category=cat,
                cwe_id=finding_data.get("cwe_id"),
                normalized_endpoint=ep,
                http_method=meth,
                affected_parameter=param,
                sink=finding_data.get("sink"),
                role_context=finding_data.get("role_context"),
                root_cause_signature=rc,
                severity=finding_data.get("severity") or "high",
                impact=clean_impact,
                status="confirmed",
                validator_id=validator_id,
                validation_record_id=v_rec_id,
                evidence_refs=clean_ev_refs,
                baseline_evidence_id=validator_record.get("baseline_evidence_id"),
                tested_evidence_id=validator_record.get("tested_evidence_id"),
                mission_id=mission_id,
                run_id=run_id,
                target_fingerprint=target_fingerprint,
                first_observed_at=now,
                last_observed_at=now,
                retest_policy="skip_if_unchanged",
            )
            db.add(row)
        else:
            row.last_observed_at = now
            row.mission_id = mission_id
            row.status = "confirmed"
            existing_ev = set(row.evidence_refs or [])
            existing_ev.update(clean_ev_refs)
            row.evidence_refs = sorted(existing_ev)
            if target_fingerprint:
                row.target_fingerprint = target_fingerprint

        db.flush()
        return row
    except Exception:
        logger.error("Failed to save confirmed finding memory %s", fp, exc_info=True)
        return None


def sync_mission_to_persistent_memory(
    state: Any,
    db: Optional[Any] = None,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Synchronize confirmed findings and test attempts at mission completion.

    Executes transactionally, updating target profile, confirmed findings, and test ledgers
    strictly within the validated active workspace.
    """
    eff_ws_id = _resolve_workspace_id(workspace_id)
    target = getattr(state, "target", "") or ""
    canon = canonical_origin(target)
    if not canon:
        return {"status": "skipped", "reason": "no target"}

    own_session = False
    if db is None:
        db = SessionLocal()
        own_session = True

    try:
        mission_id = getattr(state, "mission_id", "") or "unknown_mission"
        run_id = getattr(state, "run_id", "") or ""
        fingerprint = getattr(state, "target_fingerprint", "") or compute_target_fingerprint(canon)

        profile, _ = get_or_create_target_profile(
            db, canon, fingerprint=fingerprint, workspace_id=eff_ws_id
        )

        # 1. Synchronize confirmed findings
        confirmed_count = 0
        from app.nexus.validation import VALIDATOR_REGISTRY, verify_record_signature

        # Map validator results by target / id
        val_results = list(getattr(state, "validator_results", []) or []) + list(
            getattr(state, "validation_results", []) or []
        )

        for finding in getattr(state, "findings", []) or []:
            f_status = (
                getattr(finding, "validation_status", "")
                or getattr(finding, "finding_status", "")
                or getattr(finding, "status", "")
            )
            if f_status != "confirmed":
                continue

            v_id = getattr(finding, "validator_id", "")
            # Find matching signed validator record
            matching_vr = next(
                (
                    vr
                    for vr in val_results
                    if vr.get("result_class") == "CONFIRMED"
                    and (
                        vr.get("validator_id") == v_id
                        or (not v_id and vr.get("validator_id") in VALIDATOR_REGISTRY)
                    )
                ),
                None,
            )

            if matching_vr and verify_record_signature(matching_vr):
                f_ep = normalize_endpoint_path(getattr(finding, "affected_asset", "") or matching_vr.get("target") or "/")
                f_v_id = getattr(finding, "validator_id", "") or matching_vr.get("validator_id", "")
                f_meth = getattr(finding, "http_method", None)
                if not f_meth:
                    f_meth = "POST" if ("login" in f_ep.lower() or "auth" in f_ep.lower() or f_v_id == "auth_bypass_probe") else "GET"
                f_data = {
                    "title": getattr(finding, "title", ""),
                    "category": getattr(finding, "category", ""),
                    "cwe_id": getattr(finding, "cwe_id", None),
                    "normalized_endpoint": f_ep,
                    "http_method": f_meth,
                    "severity": getattr(finding, "severity", "high"),
                    "impact": getattr(finding, "impact", ""),
                    "evidence_refs": getattr(finding, "evidence_refs", []),
                }
                saved = save_confirmed_finding(
                    db,
                    profile.id,
                    canon,
                    f_data,
                    matching_vr,
                    mission_id=mission_id,
                    run_id=run_id,
                    target_fingerprint=fingerprint,
                    workspace_id=eff_ws_id,
                )
                if saved is not None:
                    confirmed_count += 1

        # 2. Synchronize test ledger attempts
        surfaces_tested = set(profile.coverage_summary.get("surfaces_tested", []))
        families_tested = set(profile.coverage_summary.get("families_tested", []))

        for o in getattr(state, "execution_outcomes", []) or []:
            cmd = o.get("command", "") if isinstance(o, dict) else getattr(o, "command", "")
            tool = o.get("tool", "") if isinstance(o, dict) else getattr(o, "tool", "")
            rc = o.get("result_class", "") if isinstance(o, dict) else getattr(o, "result_class", "")
            target_str = o.get("target", "") if isinstance(o, dict) else getattr(o, "target", "")

            if not target_str and cmd:
                parts = cmd.split()
                for p in parts:
                    if p.startswith("http://") or p.startswith("https://"):
                        target_str = p
                        break

            if target_str:
                ep = normalize_endpoint_path(target_str)
                surfaces_tested.add(ep)
                meth = "POST" if "-m POST" in cmd or "--method POST" in cmd else "GET"
                # Infer family
                fam = "web_configuration"
                if "login" in ep or "auth" in ep:
                    fam = "web_authentication"
                elif "search" in ep or "product" in ep:
                    fam = "sql_injection"
                elif "ftp" in ep:
                    fam = "web_file_access"
                elif "challenge" in ep or "metrics" in ep:
                    fam = "sensitive_data_exposure"
                families_tested.add(fam)
                sig = compute_test_signature(meth, ep, fam, tool or "probe")

                # Accurately classify test status and terminal outcome
                if rc == "CONFIRMED":
                    status = "CONFIRMED"
                    term_outcome = "CONFIRMED"
                elif rc == "REFUTED":
                    status = "REFUTED"
                    term_outcome = "REFUTED"
                elif rc in ("SKIPPED", "TIMEOUT", "FAILED", "CANCELLED", "INCONCLUSIVE"):
                    status = rc
                    term_outcome = rc
                else:
                    status = "ATTEMPTED"
                    term_outcome = rc or "ATTEMPTED"

                record_test_attempt(
                    db,
                    profile.id,
                    canon,
                    sig,
                    ep,
                    meth,
                    fam,
                    tool or "probe",
                    status,
                    mission_id=mission_id,
                    terminal_outcome=term_outcome,
                    fingerprint=fingerprint,
                    workspace_id=eff_ws_id,
                )

        # 3. Update target profile history and coverage
        history = list(profile.mission_history or [])
        if mission_id not in history:
            history.append(mission_id)
        profile.mission_history = history

        matrix = TargetCoverageMatrix.from_dict(profile.coverage_summary or {}, canon)
        for f in (
            db.query(FindingMemory)
            .filter(
                FindingMemory.workspace_id == eff_ws_id,
                FindingMemory.target_profile_id == profile.id,
            )
            .all()
        ):
            matrix.record_test_outcome(f.normalized_endpoint, f.category, outcome="CONFIRMED", method=f.http_method)
        cov = matrix.to_dict()
        cov["surfaces_tested"] = sorted(surfaces_tested)
        cov["families_tested"] = sorted(families_tested)
        cov["findings_count"] = (
            db.query(FindingMemory)
            .filter(
                FindingMemory.workspace_id == eff_ws_id,
                FindingMemory.target_profile_id == profile.id,
            )
            .count()
        )
        profile.coverage_summary = cov
        profile.updated_at = datetime.datetime.now(datetime.timezone.utc)

        db.commit()
        return {
            "status": "success",
            "profile_id": profile.id,
            "confirmed_synced": confirmed_count,
            "total_findings": cov["findings_count"],
        }
    except Exception as e:
        db.rollback()
        logger.error("Failed to synchronize mission %s to persistent memory", getattr(state, "mission_id", ""), exc_info=True)
        # Reconcile in-memory state: findings that failed durable persistence must fail closed
        for f in getattr(state, "findings", []) or []:
            if getattr(f, "validation_status", "") == "confirmed":
                f.validation_status = "suspected"
                f.finding_status = "suspected"
                setattr(f, "persistence_error", f"Durable commit failed: {e}")
        return {"status": "error", "reason": str(e), "confirmed_synced": 0}
    finally:
        if own_session:
            db.close()
