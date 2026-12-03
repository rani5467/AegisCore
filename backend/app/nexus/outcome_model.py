"""P40 (P2): Formal typed execution outcome taxonomy.

Independent of the legacy ``ExecutionOutcome`` dataclass in
``execution_outcome.py``. This module is the single source of truth for the
five orthogonal dimensions mandated by the hardening spec:

    ExecutionStatus     — what the gate/planner decided
    ProcessStatus       — what the OS process did
    ObservationStatus   — what the response implies for the target
    EvidenceStrength    — how strong the resulting evidence is
    FailureCause        — normalized root-cause for failure aggregation (L6)

Every concrete execution produces a record carrying all five dimensions. They
MUST remain independent — a positive observation can occur under a nonzero
process status; a blocked execution can carry useful negative evidence; a
process crash is not by itself a target response.

The taxonomy is intentionally small and stable. Tools and services that
build ``ExecutionOutcome`` should classify each dimension through the
helpers below so downstream consumers (planner, observer, evidence store,
synthesis, objective engine, UI) can rely on a closed enum space.

A new ``ExecutionRecord`` dataclass carries every dimension, a stable
``execution_id``, and the provenance fields required by the spec
(Part 3). It is the wire/storage shape.
"""

from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ── Dimension 1: execution status (the gate/planner's view) ──────────────────

class ExecutionStatus(str, enum.Enum):
    """What the execution pipeline decided."""

    EXECUTED = "EXECUTED"            # tool ran to completion in some form
    BLOCKED_POLICY = "BLOCKED_POLICY"  # gate denied; nothing ran
    TOOL_NOT_FOUND = "TOOL_NOT_FOUND"  # binary missing
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"  # argv failed validation
    TARGET_REJECTED = "TARGET_REJECTED"  # target outside scope / SSRF
    TIMEOUT = "TIMEOUT"              # killed by the runner
    RUNTIME_ERROR = "RUNTIME_ERROR"  # exception inside runner / gate
    DEPENDENCY_MISSING = "DEPENDENCY_MISSING"  # wordlist/file missing
    AUTH_FAILURE = "AUTH_FAILURE"    # creds / session unavailable
    CANCELLED = "CANCELLED"          # user/system cancellation


# ── Dimension 2: process status (the OS subprocess's view) ───────────────────

class ProcessStatus(str, enum.Enum):
    """What the OS process actually did."""

    NOT_RUN = "NOT_RUN"              # process never started
    EXIT_0 = "EXIT_0"                # clean exit
    EXIT_NONZERO = "EXIT_NONZERO"    # ran and exited with rc != 0
    SIGNALLED = "SIGNALLED"          # killed by a signal
    TIMEOUT = "TIMEOUT"              # killed by the runner
    UNKNOWN = "UNKNOWN"              # runner could not determine


# ── Dimension 3: observation status (the structured response's view) ─────────

class ObservationStatus(str, enum.Enum):
    """What the response implies for the target."""

    NONE = "NONE"                    # nothing useful observed
    INFORMATIONAL = "INFORMATIONAL"  # banner / headers / fingerprint only
    SUSPICIOUS = "SUSPICIOUS"        # behaviour worth investigating
    POSITIVE = "POSITIVE"            # a real response with content
    PROOF = "PROOF"                  # a proof-grade artifact (flag, dump)


# ── Dimension 4: evidence strength (synthesis-bound) ─────────────────────────

class EvidenceStrength(str, enum.Enum):
    """How much weight should synthesis give this record."""

    NONE = "NONE"
    WEAK = "WEAK"
    STRONG = "STRONG"
    PROOF = "PROOF"                  # proof-grade — finding becomes confirmed


# ── Dimension 5: normalized failure cause (L6 root-cause aggregation) ────────

class FailureCause(str, enum.Enum):
    """Closed root-cause taxonomy. Two distinct tools failing for the same
    cause MUST collapse to the same key so the planner can apply one
    recovery action instead of retrying the same dependency."""

    NONE = "NONE"
    TOOL_MISSING = "TOOL_MISSING"
    WORDLIST_MISSING = "WORDLIST_MISSING"
    FILE_MISSING = "FILE_MISSING"
    DEPENDENCY_MISSING = "DEPENDENCY_MISSING"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    INVALID_HTTP_METHOD = "INVALID_HTTP_METHOD"
    TARGET_INACCESSIBLE = "TARGET_INACCESSIBLE"
    TARGET_OUT_OF_SCOPE = "TARGET_OUT_OF_SCOPE"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    AUTH_FAILED = "AUTH_FAILED"
    BASELINE_MISSING = "BASELINE_MISSING"
    SPA_FALLBACK = "SPA_FALLBACK"
    NO_ROUTE = "NO_ROUTE"
    EMPTY_RESULT = "EMPTY_RESULT"
    TOOL_POLICY_BLOCK = "TOOL_POLICY_BLOCK"
    ADAPTIVE_SUPPRESSION = "ADAPTIVE_SUPPRESSION"
    TIMEOUT = "TIMEOUT"
    RUNTIME_ERROR = "RUNTIME_ERROR"
    RATE_LIMIT = "RATE_LIMIT"
    UNAVAILABLE_SERVICE = "UNAVAILABLE_SERVICE"
    UNKNOWN = "UNKNOWN"


# ── Mission stop reasons (Part 12) ──────────────────────────────────────────

class MissionStopReason(str, enum.Enum):
    OBJECTIVE_ACHIEVED = "OBJECTIVE_ACHIEVED"
    OBJECTIVE_UNACHIEVABLE = "OBJECTIVE_UNACHIEVABLE"
    TIME_BUDGET = "TIME_BUDGET"
    HARD_ITERATION_CAP = "HARD_ITERATION_CAP"
    USER_CANCELLED = "USER_CANCELLED"
    ENVIRONMENT_BLOCKED = "ENVIRONMENT_BLOCKED"
    NO_ADMISSIBLE_ACTIONS = "NO_ADMISSIBLE_ACTIONS"
    SAFETY_POLICY_BLOCKED = "SAFETY_POLICY_BLOCKED"


# ── Hypothesis / finding states (Part 7) ────────────────────────────────────

class HypothesisState(str, enum.Enum):
    PROPOSED = "PROPOSED"
    EVIDENCE_BACKED = "EVIDENCE_BACKED"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"


# ── Response / artifact type (Part 5) ───────────────────────────────────────

class ApplicationArtifactType(str, enum.Enum):
    HTML_DOCUMENT = "HTML_DOCUMENT"
    SPA_FALLBACK = "SPA_FALLBACK"
    JSON_API = "JSON_API"
    API_ERROR = "API_ERROR"
    STATIC_ASSET = "STATIC_ASSET"
    JAVASCRIPT = "JAVASCRIPT"
    BINARY = "BINARY"
    REDIRECT = "REDIRECT"
    AUTH_RESPONSE = "AUTH_RESPONSE"
    WEBSOCKET = "WEBSOCKET"
    TEXT = "TEXT"
    UNKNOWN = "UNKNOWN"


# ── The wire/storage record (Part 3) ────────────────────────────────────────

@dataclass
class ExecutionRecord:
    """Immutable record of one execution attempt.

    Carries every dimension from the taxonomy plus a stable ``execution_id``
    and full provenance. Downstream layers reference ``execution_id`` (not
    step id) so an evidence item always points at exactly one execution.
    """

    # Identity
    execution_id: str = field(default_factory=lambda: f"exec-{uuid.uuid4().hex[:12]}")
    mission_id: str = ""
    iteration_id: str = ""
    step_id: str = ""
    attempt_id: str = ""
    timestamp: float = field(default_factory=time.time)

    # What ran
    tool: str = ""
    argv: List[str] = field(default_factory=list)
    target: str = ""
    source: str = "planner"
    timeout: float = 0.0

    # What happened
    execution_status: ExecutionStatus = ExecutionStatus.EXECUTED
    process_status: ProcessStatus = ProcessStatus.NOT_RUN
    observation_status: ObservationStatus = ObservationStatus.NONE
    evidence_strength: EvidenceStrength = EvidenceStrength.NONE
    failure_cause: FailureCause = FailureCause.NONE
    block_reason: str = ""
    dependency_path: str = ""

    # Raw results
    return_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    http_status: Optional[int] = None

    # Provenance of derived facts
    observation_notes: str = ""
    artifact_type: ApplicationArtifactType = ApplicationArtifactType.UNKNOWN

    def to_dict(self) -> Dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "mission_id": self.mission_id,
            "iteration_id": self.iteration_id,
            "step_id": self.step_id,
            "attempt_id": self.attempt_id,
            "timestamp": self.timestamp,
            "tool": self.tool,
            "argv": list(self.argv),
            "target": self.target,
            "source": self.source,
            "timeout": self.timeout,
            "execution_status": self.execution_status.value,
            "process_status": self.process_status.value,
            "observation_status": self.observation_status.value,
            "evidence_strength": self.evidence_strength.value,
            "failure_cause": self.failure_cause.value,
            "block_reason": self.block_reason,
            "dependency_path": self.dependency_path,
            "return_code": self.return_code,
            "stdout": self.stdout[:2000],
            "stderr": self.stderr[:2000],
            "duration": self.duration,
            "http_status": self.http_status,
            "observation_notes": self.observation_notes,
            "artifact_type": self.artifact_type.value,
        }


# ── Helpers ─────────────────────────────────────────────────────────────────

#: Tools that scan wordlists. A failure with WORDLIST_MISSING collapses to
#: one root-cause key so the planner does not retry all of them.
WORDLIST_TOOLS = frozenset({
    "ffuf", "gobuster", "feroxbuster", "dirb", "dirsearch", "wfuzz",
    "nikto", "wpscan", "nuclei", "hydra", "medusa", "john",
})


def classify_failure_cause(record: ExecutionRecord) -> FailureCause:
    """Map an ExecutionRecord to a normalized FailureCause.

    Pure function: no I/O, deterministic. Call this once when the
    record is finalized; the planner will then aggregate by cause.
    """
    if record.execution_status == ExecutionStatus.BLOCKED_POLICY:
        if record.block_reason in ("URL_POLICY", "SSRF", "SSRF_DENIED",
                                   "SSRF_TARGET_BLOCKED"):
            return FailureCause.TARGET_OUT_OF_SCOPE
        if record.block_reason in ("INTERPRETER_DENIED", "PATH_DENIED",
                                   "TOOL_DANGEROUS_COMBO",
                                   "TOOL_FORBIDDEN_ARG",
                                   "ADAPTIVE_SUPPRESSION"):
            return FailureCause.TOOL_POLICY_BLOCK
        if record.block_reason == "BASELINE_REQUIRED":
            return FailureCause.BASELINE_MISSING
        if record.block_reason in ("HITL_DENIED", "HITL_EXPIRED",
                                   "HITL_TIMEOUT"):
            return FailureCause.SAFETY_POLICY_BLOCK
        return FailureCause.TOOL_POLICY_BLOCK

    if record.execution_status == ExecutionStatus.TOOL_NOT_FOUND:
        return FailureCause.TOOL_MISSING
    if record.execution_status == ExecutionStatus.DEPENDENCY_MISSING:
        # Wordlist-shaped dep vs file-shaped dep
        if (record.tool in WORDLIST_TOOLS
                or _looks_like_wordlist(record.dependency_path)
                or _looks_like_wordlist(record.stderr)):
            return FailureCause.WORDLIST_MISSING
        return FailureCause.FILE_MISSING
    if record.execution_status == ExecutionStatus.AUTH_FAILURE:
        if "auth" in (record.stderr or "").lower() and "fail" in (record.stderr or "").lower():
            return FailureCause.AUTH_FAILED
        return FailureCause.AUTH_REQUIRED
    if record.execution_status == ExecutionStatus.TARGET_REJECTED:
        return FailureCause.TARGET_OUT_OF_SCOPE
    if record.execution_status == ExecutionStatus.TIMEOUT:
        return FailureCause.TIMEOUT
    if record.execution_status == ExecutionStatus.INVALID_ARGUMENTS:
        return FailureCause.INVALID_ARGUMENTS
    if record.execution_status == ExecutionStatus.RUNTIME_ERROR:
        # Best-effort classification from stderr / stdout
        text = (record.stderr or "") + "\n" + (record.stdout or "")
        low = text.lower()
        if "connection refused" in low or "no route to host" in low \
                or "network is unreachable" in low or "timed out" in low \
                or "name resolution" in low:
            return FailureCause.TARGET_INACCESSIBLE
        if "missing" in low and ("wordlist" in low or "file" in low
                                 or "no such file" in low):
            return FailureCause.WORDLIST_MISSING if "wordlist" in low \
                else FailureCause.FILE_MISSING
        if "rate limit" in low or "429" in text:
            return FailureCause.RATE_LIMIT
        if "503" in text or "service unavailable" in low:
            return FailureCause.UNAVAILABLE_SERVICE
        return FailureCause.RUNTIME_ERROR

    if record.artifact_type == ApplicationArtifactType.SPA_FALLBACK:
        return FailureCause.SPA_FALLBACK

    return FailureCause.NONE


def looks_like_spa_fallback(headers: Dict[str, str], body: str,
                            path: str = "") -> bool:
    """Deterministic SPA-fallback detector. Multiple signals, not one.

    The content-type alone is NOT enough. We require at least one of:
      * an SPA-framework root marker (<app-root>, <router-outlet>, …)
      * a framework identifier in the body (Angular, React, Vue, …)
      * a Juice Shop / "single page" title

    This deliberately keeps the heuristic conservative: a small
    hand-written HTML page (e.g. ``<html><body>Hello</body></html>``) is
    NOT misclassified as an SPA.
    """
    if not body:
        return False
    low_body = body.lower()
    ct = (headers or {}).get("content-type", "") or (headers or {}).get("Content-Type", "")
    ct_low = ct.lower()
    if "application/json" in ct_low:
        return False
    if "text/html" not in ct_low and "<!doctype html" not in low_body \
            and "<html" not in low_body:
        return False
    spa_root_markers = (
        "<app-root", "<router-outlet", "ng-version", "data-beasties-container",
        "data-reactroot", "id=\"__next\"", "id=\"app\"",
    )
    framework_markers = (
        "owasp juice shop", "juice shop", "single page application",
        "angular", "react", "vue", "svelte", "ember",
    )
    if any(m in low_body for m in spa_root_markers):
        return True
    if "<title>" in low_body and any(m in low_body for m in framework_markers):
        return True
    if any(m in low_body for m in framework_markers) and len(body) < 64 * 1024:
        # A small HTML page that mentions a framework in its body is
        # likely the framework's bootstrap page. Conservative: only
        # when the body also names the framework.
        return True
    return False


def artifact_type_from_response(headers: Dict[str, str], body: str,
                                status: int = 0) -> ApplicationArtifactType:
    """First-pass deterministic response classification.

    No LLM. The LLM may *interpret* the structured artifact but it must
    not perform this classification.
    """
    ct = (headers or {}).get("content-type", "") or (headers or {}).get("Content-Type", "")
    ct_low = ct.lower()
    body = body or ""
    low_body = body.lower()
    if status in (301, 302, 303, 307, 308):
        return ApplicationArtifactType.REDIRECT
    if status in (101,) or "websocket" in (headers.get("upgrade", "").lower()
                                           if headers else ""):
        return ApplicationArtifactType.WEBSOCKET
    if "application/json" in ct_low:
        if status >= 400:
            return ApplicationArtifactType.API_ERROR
        return ApplicationArtifactType.JSON_API
    if "javascript" in ct_low or path_looks_like_js(body):
        return ApplicationArtifactType.JAVASCRIPT
    if "image/" in ct_low or "application/octet-stream" in ct_low:
        return ApplicationArtifactType.BINARY
    if "text/css" in ct_low:
        return ApplicationArtifactType.STATIC_ASSET
    if "text/html" in ct_low or "<!doctype html" in low_body or "<html" in low_body:
        if looks_like_spa_fallback(headers or {}, body):
            return ApplicationArtifactType.SPA_FALLBACK
        return ApplicationArtifactType.HTML_DOCUMENT
    if "text/plain" in ct_low or "application/xml" in ct_low:
        return ApplicationArtifactType.TEXT
    return ApplicationArtifactType.UNKNOWN


def path_looks_like_js(body: str) -> bool:
    """Heuristic: a body that *looks* like a JavaScript bundle (first 4 KiB)."""
    head = (body or "")[:4096]
    if not head:
        return False
    if head.lstrip().startswith(("function ", "const ", "let ", "var ",
                                  "import ", "export ", "/*", "//", "({", "{")):
        return True
    return False


def _looks_like_wordlist(s: str) -> bool:
    if not s:
        return False
    low = s.lower()
    return ("wordlist" in low or "/usr/share/wordlists" in low
            or "/usr/share/dirb" in low or "/usr/share/dirbuster" in low
            or "seclists" in low)
