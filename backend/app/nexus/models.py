"""Pydantic models for NEXUS mission state."""
from __future__ import annotations
from enum import Enum
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional, Literal


class EvidencePolarity(str, Enum):
    """ARCHITECTURE: explicit polarity for every evidence item.

    RULE 2 (architectural rules): negative evidence MUST NEVER become a
    finding, increase validation/exploitation scores, or be promoted to a
    vulnerability. Polarity is computed at evidence-creation time and
    travels with the item so later synthesis/candidate/score code cannot
    silently mix the polarities.

    POSITIVE  — observation that, on its own, advances a vulnerability
                hypothesis (e.g. "parameter accepted payload and changed
                 behavior", "exploit succeeded").
    NEGATIVE  — observation that explicitly asserts the absence of a
                vulnerability or the failure of a hypothesis (e.g.
                "no CVE identified", "not injectable", "scan result:
                negative").
    NEUTRAL   — everything else (banner, header, directory listing,
                HTTP 200, technology identification, port discovery).
    """
    POSITIVE = "positive"
    NEGATIVE = "negative"
    NEUTRAL = "neutral"


class FindingStatus(str, Enum):
    """ARCHITECTURE: legal monotonic status transitions for findings.

    RULE 15: legal path is CANDIDATE -> SUSPECTED -> VALIDATED -> CONFIRMED
    and findings may only move FORWARD through the chain. Illegal
    transitions (e.g. direct OBSERVATION->CONFIRMED or NEGATIVE_EVIDENCE->
    SUSPECTED) are blocked at the code level, not via planner prompts.
    """
    CANDIDATE = "candidate"
    SUSPECTED = "suspected"
    VALIDATED = "validated"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


_LEGAL_TRANSITIONS: Dict[FindingStatus, set] = {
    FindingStatus.CANDIDATE: {FindingStatus.SUSPECTED, FindingStatus.REJECTED,
                              FindingStatus.INCONCLUSIVE},
    FindingStatus.SUSPECTED: {FindingStatus.VALIDATED, FindingStatus.REJECTED,
                              FindingStatus.INCONCLUSIVE, FindingStatus.CANDIDATE},
    FindingStatus.VALIDATED: {FindingStatus.CONFIRMED, FindingStatus.REJECTED,
                              FindingStatus.INCONCLUSIVE},
    FindingStatus.CONFIRMED: set(),
    FindingStatus.REJECTED: set(),
    FindingStatus.INCONCLUSIVE: {FindingStatus.SUSPECTED, FindingStatus.CANDIDATE,
                                 FindingStatus.VALIDATED, FindingStatus.REJECTED},
}


def is_legal_finding_transition(src: FindingStatus, dst: FindingStatus) -> bool:
    """True when ``src`` -> ``dst`` is a legal monotonic status change."""
    if src == dst:
        return True
    return dst in _LEGAL_TRANSITIONS.get(src, set())


class HypothesisStatus(str, Enum):
    """ARCHITECTURE: legal monotonic status for typed Hypothesis objects.

    RULE 5: a hypothesis has a real lifecycle:

        OPEN  -> TESTING -> SUPPORTED / DISPROVEN / INCONCLUSIVE
              -> VALIDATED -> CLOSED

    Transitions are gated by is_legal_hypothesis_transition().
    """
    OPEN = "open"
    TESTING = "testing"
    SUPPORTED = "supported"
    DISPROVEN = "disproven"
    INCONCLUSIVE = "inconclusive"
    VALIDATED = "validated"
    CLOSED = "closed"


_LEGAL_HYPOTHESIS_TRANSITIONS: Dict[HypothesisStatus, set] = {
    HypothesisStatus.OPEN: {HypothesisStatus.TESTING, HypothesisStatus.DISPROVEN,
                            HypothesisStatus.INCONCLUSIVE, HypothesisStatus.CLOSED},
    HypothesisStatus.TESTING: {HypothesisStatus.SUPPORTED, HypothesisStatus.DISPROVEN,
                               HypothesisStatus.INCONCLUSIVE, HypothesisStatus.CLOSED},
    HypothesisStatus.SUPPORTED: {HypothesisStatus.VALIDATED, HypothesisStatus.DISPROVEN,
                                 HypothesisStatus.INCONCLUSIVE, HypothesisStatus.CLOSED},
    HypothesisStatus.VALIDATED: {HypothesisStatus.CLOSED},
    HypothesisStatus.DISPROVEN: {HypothesisStatus.CLOSED},
    HypothesisStatus.INCONCLUSIVE: {HypothesisStatus.OPEN, HypothesisStatus.TESTING,
                                    HypothesisStatus.DISPROVEN, HypothesisStatus.CLOSED},
    HypothesisStatus.CLOSED: set(),
}


def is_legal_hypothesis_transition(src: HypothesisStatus, dst: HypothesisStatus) -> bool:
    if src == dst:
        return True
    return dst in _LEGAL_HYPOTHESIS_TRANSITIONS.get(src, set())


class ObservationKind(str, Enum):
    """ARCHITECTURE: explicit classification of every observation (RULE 4).

    Findings MUST be derived from typed observations; an observation
    is typed and the synthesis code is forbidden from promoting it past
    a step the type does not authorize.
    """
    SERVICE_BANNER = "service_banner"
    SERVICE_PORT = "service_port"
    TECHNOLOGY_FINGERPRINT = "technology_fingerprint"
    HTTP_RESPONSE = "http_response"
    DIRECTORY_LISTING = "directory_listing"
    AUTHENTICATION_SIGNAL = "authentication_signal"
    INJECTION_INDICATOR = "injection_indicator"
    XSS_REFLECTION = "xss_reflection"
    SSRF_INDICATOR = "ssrf_indicator"
    EXCEPTION = "exception"
    FILE_EXPOSURE = "file_exposure"
    GENERIC = "generic"


class MissionStep(BaseModel):
    id: int
    description: str
    tool: Optional[str] = None
    command: Optional[str] = None
    status: Literal["pending", "running", "done", "failed", "cancelled", "skipped"] = "pending"
    terminal_reason: Optional[str] = None
    output: Optional[str] = None
    findings: List[str] = Field(default_factory=list)
    outcome: Optional[Dict[str, Any]] = None

    # ── Rule 11: hypothesis-first reflection context ──────────────────────
    hypothesis_id: Optional[str] = None
    target_asset: Optional[str] = None
    objective: Optional[str] = None
    expected_information_gain: Optional[float] = None
    expected_validation_progress: Optional[float] = None
    required_evidence: Optional[str] = None
    candidate_capability: Optional[str] = None

    # ── Admission verdict (set by the admission layer) ─────────────────────
    admission_decision: Optional[str] = None
    admission_score: Optional[float] = None
    admission_competing: Optional[float] = None
    admission_reason: Optional[str] = None
    admission_tag: Optional[str] = None
    admission_hypotheses: Optional[List[str]] = None
    admission_capability_id: Optional[str] = None
    validation_candidate_key: Optional[str] = None

    class Config:
        extra = "allow"


class Asset(BaseModel):
    asset_id: str
    canonical_name: str = ""
    host: str = ""
    port: Optional[int] = None
    protocol: str = "tcp"
    os: str = "unknown"
    authenticated_user: str = ""
    privilege_level: str = "unauthenticated"
    access_channel: str = "network"
    domain: str = "General"
    environment: str = "standard"
    scope_identity: str = ""

    @classmethod
    def from_target(cls, target: str, goal: str = "") -> "Asset":
        import uuid
        host = target
        port = None
        user = ""
        if "@" in target:
            user, rest = target.split("@", 1)
            host = rest
        if ":" in host:
            parts = host.split(":", 1)
            host = parts[0]
            try:
                port = int(parts[1])
            except ValueError:
                pass
        return cls(
            asset_id=f"asset-{uuid.uuid4().hex[:8]}",
            canonical_name=target,
            host=host,
            port=port,
            authenticated_user=user,
            privilege_level="low" if user else "unauthenticated",
        )



class Hypothesis(BaseModel):
    """ARCHITECTURE: typed reasoning hypothesis (RULE 5).

    The agent reasons through the lifecycle:

        Observation -> Hypothesis -> Experiment/task -> Outcome
                    -> Evidence -> Hypothesis update -> Next action

    ``category`` is one of the validation class labels (e.g. "sql_injection",
    "xss", "ssrf", "web_authentication"). ``target`` is the URL the
    hypothesis applies to. ``required_evidence`` describes the smallest
    observable change that would prove the hypothesis (e.g. "successful
    auth bypass returns HTTP 200 with admin token"); ``validation_strategy``
    is the deterministic capability the planner will use to test it.
    """
    id: str
    target: str = ""
    attack_class: str = ""
    category: str = ""
    rationale: str = ""
    source_evidence_refs: List[str] = Field(default_factory=list)
    evidence_refs: List[str] = Field(default_factory=list)
    required_evidence: str = ""
    validation_strategy: str = ""
    confidence: float = 0.5
    test_plan: List[str] = Field(default_factory=list)
    expected_signal: str = ""
    status: str = "active"   # legacy default; prefer hypothesis_status
    # ── ARCHITECTURE: typed hypothesis lifecycle (RULE 5) ──
    hypothesis_status: str = "open"
    attempts: int = 0
    last_tested_at: float = 0.0
    resolution: str = ""
    validator_id: str = ""
    created_at: float = 0.0


class ObjectiveScoresModel(BaseModel):
    reachability_score: float = 0.0
    recon_score: float = 0.0
    enumeration_score: float = 0.0
    attack_surface_score: float = 0.0
    hypothesis_score: float = 0.0
    validation_score: float = 0.0
    exploitation_score: float = 0.0
    evidence_score: float = 0.0

    def bump_recon(self, delta: float = 0.1) -> None:
        self.recon_score = min(1.0, max(0.0, self.recon_score + delta))

    def bump_exploitation(self, delta: float = 0.1) -> None:
        self.exploitation_score = min(1.0, max(0.0, self.exploitation_score + delta))

    def bump_reachability(self, delta: float = 0.1) -> None:
        self.reachability_score = min(1.0, max(0.0, self.reachability_score + delta))

    def bump_enumeration(self, delta: float = 0.1) -> None:
        self.enumeration_score = min(1.0, max(0.0, self.enumeration_score + delta))

    def bump_hypothesis(self, delta: float = 0.1) -> None:
        self.hypothesis_score = min(1.0, max(0.0, self.hypothesis_score + delta))

    def bump_validation(self, delta: float = 0.1) -> None:
        self.validation_score = min(1.0, max(0.0, self.validation_score + delta))






class BrowserApiRequestObservation(BaseModel):
    method: str = "GET"
    url: str = ""
    status: Optional[int] = None
    content_type: str = ""
    bytes: Optional[int] = None


class BrowserObservation(BaseModel):
    observation_id: str = ""
    mission_id: str = ""
    target: str = ""
    page_url: str = ""
    final_url: str = ""
    http_status: Optional[int] = None
    title: str = ""
    links: List[str] = Field(default_factory=list)
    forms: List[str] = Field(default_factory=list)
    inputs: List[str] = Field(default_factory=list)
    scripts: List[str] = Field(default_factory=list)
    api_requests: List[BrowserApiRequestObservation] = Field(default_factory=list)
    security_headers: Dict[str, str] = Field(default_factory=dict)
    missing_security_headers: List[str] = Field(default_factory=list)
    cookies_metadata: List[Dict[str, str]] = Field(default_factory=list)
    storage_metadata: List[Dict[str, Any]] = Field(default_factory=list)
    console_events: List[str] = Field(default_factory=list)
    technologies: List[str] = Field(default_factory=list)
    scope_blocked: bool = False
    scope_block_reason: str = ""
    observed_at: float = 0.0


class HttpRequestIdentity(BaseModel):
    """Immutable identity binding for HTTP request observations.
    Binds method, normalized URL, target, run/mission identity, execution context,
    response status, actual Content-Type, and response hash.
    """
    method: str = "GET"
    normalized_url: str = ""
    target: str = ""
    mission_id: str = ""
    execution_context: Any = ""
    response_status: int = 0
    content_type: str = ""
    response_hash: str = ""

    def identity_hash(self) -> str:
        import hashlib
        import json
        m = (self.method or "GET").upper().strip()
        u = (self.normalized_url or "").strip().lower()
        t = (self.target or "").strip().lower()
        mid = (self.mission_id or "").strip()
        ctx = json.dumps(self.execution_context, sort_keys=True) if isinstance(self.execution_context, dict) else str(self.execution_context or "").strip()
        st = str(self.response_status or 0)
        ct = (self.content_type or "").split(";")[0].strip().lower()
        rh = (self.response_hash or "").strip()
        raw = f"{m}|{u}|{t}|{mid}|{ctx}|{st}|{ct}|{rh}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class EvidenceItem(BaseModel):
    id: str
    source_tool: str
    target: str
    observation: str = ""
    normalized_fact: str = ""
    timestamp: float = 0.0
    confidence: float = 0.5
    references: List[str] = Field(default_factory=list)
    sources: List[str] = Field(default_factory=list)     # distinct corroborating tools
    # ── Stage 1: structured request binding (reasoning study §23) ──
    # The observation is annotated with the REQUEST(S) that produced it.
    # Empty on legacy items; candidate generation trusts these over
    # free-text path mentions. endpoint is the PATH ONLY ("/products");
    # parameter the first observed query-parameter NAME ("id").
    # ``cells`` records EVERY distinct structural cell ("GET /products?id")
    # this fact was observed on — evidence identity remains the fact text
    # (P4-B corroboration), while target-binding becomes multi-cell.
    endpoint: str = ""
    method: str = ""
    parameter: str = ""
    request_url: str = ""
    request_urls: List[str] = Field(default_factory=list)
    cells: List[str] = Field(default_factory=list)
    # Stage 4: explicit evidence relations ("contradicts:e9", "supports:e3")
    # — later observations never overwrite earlier ones; conflicts are
    # recorded on BOTH items and both survive.
    relations: List[str] = Field(default_factory=list)
    # ── P42 F-03: structured identity (distinct from fact text) ──
    # ``evidence_key_secondary`` is the canonical (method, endpoint,
    # parameter) tuple — the SURFACE identity that lets us merge two
    # observations of the same fact on the same surface while keeping
    # the parameter VALUE distinct so security-relevant differences
    # are preserved (e.g. /profile?id=1 vs /profile?id=2 are the same
    # SURFACE but distinct REQUEST INSTANCES).
    surface_key: str = ""
    object_identifier: str = ""  # the observed id=value (e.g. "1", "2")
    representation: str = ""     # the resource representation hint
    # ── ARCHITECTURE: explicit evidence polarity (RULE 2) ──
    # NEGATIVE evidence MUST NEVER become a finding. Computed at evidence-
    # creation time using the same negative-verdict regex as synthesis
    # (see app.nexus.evidence.classify_polarity) and re-validated on read.
    polarity: str = "neutral"
    # ── ARCHITECTURE: typed observation (RULE 4) ──
    # Synthesis rules in the state machine consult ``observation_kind`` to
    # decide which transitions are legal for an item. The kind is set at
    # evidence creation time from the source tool and the fact text.
    observation_kind: str = "generic"
    # ── ARCHITECTURE: validator provenance (RULE 3) ──
    # When a finding is promoted to VALIDATED or CONFIRMED, the evidence
    # items it cites get a validator reference. Negative items
    # (polarity="negative") cannot be promoted; positive items without
    # ``validator_id`` cannot be promoted past SUSPECTED.
    validator_id: str = ""
    validation_result: str = ""
    validation_timestamp: float = 0.0
    candidate_id: Optional[str] = None
    mission_id: Optional[str] = None
    run_id: Optional[str] = None
    # ── Additive Hardening: deduplication and reconciliation ──
    observation_count: int = 1
    evidence_fingerprint: str = ""
    request_identity: Optional[Dict[str, Any]] = None
    reconciled_state: str = "CONFIRMED"
    is_default_server_page: bool = False
    is_baseline_match: bool = False

    class Config:
        extra = "allow"


class Finding(BaseModel):
    id: str
    title: str
    description: Optional[str] = None
    category: str = "vulnerability"
    affected_asset: str
    severity: str = "info"
    confidence: float = 0.5
    evidence_refs: List[str] = Field(default_factory=list)
    candidate_id: Optional[str] = None
    # Legacy Literal kept for back-compat with every existing test/serialization
    # that writes "suspected"/"confirmed"/"rejected". The new state machine in
    # synthesis.py transitions only through CANDIDATE/SUSPECTED/VALIDATED/
    # CONFIRMED/REJECTED/INCONCLUSIVE (see FindingStatus).
    validation_status: Literal["suspected", "confirmed", "rejected"] = "suspected"
    impact: Optional[str] = None
    remediation: str = ""
    # ── ARCHITECTURE: typed finding status (RULE 15) ──
    # CANDIDATE | SUSPECTED | VALIDATED | CONFIRMED | REJECTED | INCONCLUSIVE
    # ``validation_status`` is the legacy field; ``finding_status`` is the
    # new authoritative one. Synthesis.py writes both so old consumers and
    # the benchmark diagnostics see consistent data.
    finding_status: str = "candidate"
    # ── ARCHITECTURE: validator provenance (RULE 3 / RULE 13) ──
    # A finding may only reach CONFIRMED when at least one of its OWN
    # evidence items has validator_id != "". validator_id is the identity
    # of the (deterministic) validator that produced positive proof.
    validator_id: str = ""
    validation_result: str = ""
    validation_evidence_refs: List[str] = Field(default_factory=list)
    validation_timestamp: float = 0.0
    # provenance: which subsystem produced the finding
    provenance: str = "synthesis"
    # Root-cause deduplication
    root_cause_fingerprint: str = ""
    root_cause_group: str = ""
    # Novelty interface (Section 18)
    novelty_status: str = "NOT_ASSESSED"  # UNKNOWN | NOT_ASSESSED
    sources: List[str] = Field(default_factory=list)
    persistence_error: Optional[str] = None


class CTFObjective(BaseModel):
    """Phase 4: the deterministic model of what the mission is trying to
    achieve. Pure state — the engine that builds/updates it lives in
    ctf_objective.py. Completion is NEVER set by the LLM: it is only ever
    reached through the existing deterministic verification gates (flag
    capture, credential/answer retrieval, confirmed vulnerability)."""

    objective_id: str
    objective_type: str                       # FLAG_CAPTURE | PROOF_OF_EXPLOIT | ...
    mission_goal: str = ""
    target: str = ""
    success_conditions: List[str] = Field(default_factory=list)
    flag_patterns: List[str] = Field(default_factory=list)
    relevant_surface_types: List[str] = Field(default_factory=list)
    objective_relevance: float = 0.0          # how relevant the goal is to this type
    progress: float = 0.0                     # 0..1 evidence-driven
    state: str = "DISCOVERY"                  # DISCOVERY|ENUMERATION|HYPOTHESIS|VALIDATION|EXPLOITATION|VERIFY|COMPLETE
    blocked_paths: List[Dict[str, Any]] = Field(default_factory=list)
    completed: bool = False
    completion_reason: str = ""
    provenance: str = "deterministic"


class PotentialFinding(BaseModel):
    """P4-C: structured validation hypothesis created deterministically from
    evidence — category, target, evidence refs, confidence, approved
    validation capability classes, and priority."""

    id: str
    category: str
    target: str
    evidence_refs: List[str] = Field(default_factory=list)
    confidence: float = 0.0
    validation_candidates: List[str] = Field(default_factory=list)
    priority: Literal["low", "medium", "high"] = "medium"
    # ── Phase 4: objective-aware candidate signals (defaults keep generic
    # missions byte-identical; filled only when a CTFObjective exists) ──
    objective_relevance: float = 0.0
    objective_gain: float = 0.0
    objective_progress: float = 0.0
    objective_blocked_reason: str = ""
    # Validation Queue Fields (P42 Integrity & Handoff & Autonomous Hardening)
    hypothesis_id: str = ""
    affected_surface: str = ""
    vulnerability_class: str = ""
    proposed_validator: str = ""
    validation_state: str = "UNTESTED"  # UNTESTED | CANDIDATE | VALIDATION_READY | VALIDATING | CONFIRMED | REFUTED | BLOCKED
    last_validation_attempt: float = 0.0
    failure_reason: str = ""
    retry_count: int = 0
    # Autonomous Hardening - Validation Context
    endpoint: str = ""
    method: str = "GET"
    parameter: str = ""
    payload: str = ""
    authentication_state: str = "ANONYMOUS"  # ANONYMOUS | AUTHENTICATED | ADMIN
    token_reference: str = ""
    prerequisite_findings: List[str] = Field(default_factory=list)
    required_headers: Dict[str, str] = Field(default_factory=dict)
    expected_security_behavior: str = ""
    baseline_response: str = ""
    validation_response: str = ""
    root_cause_fingerprint: str = ""
    semantic_classification: str = ""
    trusted_validator_record: Optional[Dict[str, Any]] = None
    validator_result_id: str = ""

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "validation_state":
            try:
                old = self.__dict__.get("validation_state")
            except Exception:
                old = None
            if old is not None and old != value:
                from app.nexus.validation_controller import validate_transition
                validate_transition(old, value)
        elif name == "trusted_validator_record":
            if value is not None:
                from app.nexus.validation import verify_record_signature
                if not verify_record_signature(value, candidate_id=self.id, target=self.target):
                    raise ValueError(
                        f"Cannot attach invalid, unsigned, or mismatched validator record to candidate {self.id}"
                    )
        super().__setattr__(name, value)

    def model_post_init(self, __context: Any) -> None:
        if not self.hypothesis_id:
            self.hypothesis_id = self.id
        if not self.affected_surface:
            self.affected_surface = self.target
        if not self.vulnerability_class:
            self.vulnerability_class = self.category
        if self.validation_state == "CONFIRMED":
            from app.nexus.validation import verify_record_signature
            rec = getattr(self, "trusted_validator_record", None)
            if not rec or not verify_record_signature(rec, candidate_id=self.id, target=self.target):
                object.__setattr__(self, "validation_state", "UNTESTED")


class ChainEdge(BaseModel):
    """Phase 6: one evidence-backed relationship between two chain nodes.

    Every edge carries its provenance: the evidence IDs it is grounded in
    and the deterministic subsystem that produced it. Edges are never based
    on speculative LLM claims."""

    edge_id: str
    source: str
    target: str
    edge_type: str = "LEADS_TO"       # DISCOVERED_FROM|SUPPORTS|ENABLES|REQUIRES|LEADS_TO|CONTRADICTS|BLOCKS|VERIFIES
    confidence: float = 0.5
    evidence_refs: List[str] = Field(default_factory=list)
    provenance: str = "evidence_store"  # surface_tracker|evidence_store|validation|objective
    timestamp: float = 0.0
    cost: float = 0.0
    prerequisite: str = ""


class AttackChain(BaseModel):
    """Phase 6: one candidate path through the attack-chain graph.

    Pure planning state: the engine that builds it (attack_chain.py) never
    executes anything; the planner may only rank and describe it. Status
    transitions are deterministic (state machine in attack_chain.py)."""

    chain_id: str
    mission_id: str = ""
    objective_id: str = ""
    node_ids: List[str] = Field(default_factory=list)
    edges: List[ChainEdge] = Field(default_factory=list)
    confidence: float = 0.0
    expected_value: float = 0.0
    estimated_cost: float = 0.0
    score: float = 0.0
    status: str = "PROPOSED"          # PROPOSED|PARTIALLY_SUPPORTED|READY|IN_PROGRESS|BLOCKED|SUCCEEDED|REFUTED|ABANDONED
    prerequisites: List[str] = Field(default_factory=list)
    blockers: List[str] = Field(default_factory=list)
    provenance: str = "deterministic"
    created_at: float = 0.0
    updated_at: float = 0.0
    selected_count: int = 0
    objective_progress_at_creation: float = 0.0


class MissionState(BaseModel):
    goal: str
    target: Optional[str] = None
    canonical_asset: Optional[Asset] = None
    active_domain: str = ""
    active_session: Optional[Any] = None
    execution_context: str = "LOCAL"
    target_scope: Optional[Any] = None
    # ── ARCHITECTURE: objective scores (RULE 6) ──
    # Authoritative Pydantic model. ONLY the ObjectiveScoreUpdater
    # mutates this object — every other piece of code reads it.
    objective_scores: Optional["ObjectiveScoresModel"] = None


    # Stage 0: unique per-mission identity namespacing tool-output memory

    # collections (set by run_mission; never shared across missions).
    mission_id: str = ""
    is_benchmark: bool = False
    # Explicit local benchmark profiles are guided, reproducible assessments.
    # They remain subject to the normal execution and validation gates.
    benchmark_profile: str = ""
    full_pentest_mode: bool = False
    steps: List[MissionStep] = Field(default_factory=list)
    current_step: int = 0
    iteration: int = 0
    max_iterations: int = 25
    status: Literal["planning", "executing", "observing", "reflecting", "complete", "failed", "incomplete", "blocked"] = "planning"
    evidence: List[str] = Field(default_factory=list)
    evidence_items: List[EvidenceItem] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    # P42 F-15: candidate drop telemetry. Every ``_candidate_from_item``
    # ``return None`` branch must append here so the planner never
    # silently discards structured facts. The log is bounded to avoid
    # unbounded growth on long-running missions.
    candidate_drop_log: List[Dict[str, Any]] = Field(default_factory=list)
    # P42 F-20: chain-backed candidate telemetry. Every chain-backed
    # candidate that enters the validation queue appends a record
    # here so the harness can distinguish "natural confidence" from
    # "chain-backed" admissions.
    validation_events: List[Dict[str, Any]] = Field(default_factory=list)
    # P42 F-01/F-02: typed challenge state. Keys are challenge keys (e.g.
    # "loginAdminChallenge") or ids; values are ``ChallengeRecord``.
    # Default is an empty dict so existing tests / missions keep working.
    challenge_state: Dict[str, Any] = Field(default_factory=dict)
    # Raw challenge-completion observations captured by the agent.
    # P42 F-02: kept separate from the logical challenge_state so a
    # single challenge may have multiple raw events (e.g. catalog
    # fetch + frontend toast + notification) without becoming
    # multiple logical challenges.
    challenge_events: List[Dict[str, Any]] = Field(default_factory=list)
    # Defer ledger for budget-pruned plan steps (P42 F-10).
    deferred_plan_steps: List[Dict[str, Any]] = Field(default_factory=list)
    discovered_services: List[str] = Field(default_factory=list)
    strategy_plateaus: List[Dict[str, Any]] = Field(default_factory=list)
    plateau_streak: int = 0
    stopped_reason: str = ""
    actual_stop_reason: Optional[str] = ""
    terminal_classification: Literal["COMPLETE", "PARTIAL", "BLOCKED", "FAILED", "UNKNOWN"] = "UNKNOWN"
    allowed_stop_reasons: List[str] = Field(default_factory=list)
    service_inventory: List[Dict[str, Any]] = Field(default_factory=list)
    repeated_response_fingerprints: Dict[str, Any] = Field(default_factory=dict)
    scanner_artifacts: List[Dict[str, Any]] = Field(default_factory=list)
    service_baselines: Dict[str, Any] = Field(default_factory=dict)
    pending_work_items: List[Dict[str, Any]] = Field(default_factory=list)
    report: str = ""
    # Plan evolution & progress adaptation ledger
    initial_plan: List[Dict[str, Any]] = Field(default_factory=list)
    plan_adaptations: List[Dict[str, Any]] = Field(default_factory=list)
    # Token consumption accounting & million tokens calculation
    token_usage: Dict[str, Any] = Field(default_factory=dict)
    failed_commands: List[str] = Field(default_factory=list)

    flags_captured: List[str] = Field(default_factory=list)
    completed_objectives: List[str] = Field(default_factory=list)
    start_time: float = 0.0
    start_monotonic: float = 0.0
    startup_duration: float = 0.0
    active_execution_duration: float = 0.0
    reflection_duration: float = 0.0
    finalization_duration: float = 0.0
    max_duration: float = 600.0  # 10 minutes
    no_time_limit: bool = False
    last_same_command_count: int = 0
    last_same_command: str = ""
    plan_source: str = "ai"          # "ai" | "fallback" (P3-A: never silent)
    model_used: str = ""
    ai_error: str = ""
    mission_context: Dict[str, Any] = Field(default_factory=dict)
    execution_outcomes: List[Dict[str, Any]] = Field(default_factory=list)
    failed_strategies: List[Dict[str, Any]] = Field(default_factory=list)
    # ── P4-C: validation-first objective tracking ──
    objective_phase: Literal["RECON", "ENUMERATION", "HYPOTHESIS", "VALIDATION",
                             "EXPLOITATION", "CONFIRMATION", "REPORT"] = "RECON"
    potential_findings: List[PotentialFinding] = Field(default_factory=list)
    hypotheses: List[Hypothesis] = Field(default_factory=list)
    # P42 Telemetry Counters
    hypotheses_created_count: int = 0
    hypotheses_validated_count: int = 0
    hypotheses_confirmed_count: int = 0
    hypotheses_rejected_count: int = 0
    validator_invocations_count: int = 0
    validator_successes_count: int = 0
    redundant_actions_count: int = 0
    tool_capability_failures_count: int = 0
    # Reconciled validator metrics (Fix #11)
    candidates_created_count: int = 0
    validation_ready_count: int = 0
    validators_selected_count: int = 0
    validator_started_count: int = 0
    validator_completed_count: int = 0
    validator_confirmed_count: int = 0
    validator_refuted_count: int = 0
    validator_blocked_count: int = 0
    validator_failed_count: int = 0
    tool_durations: Dict[str, float] = Field(default_factory=dict)   # cumulative seconds

    tool_attempts: Dict[str, int] = Field(default_factory=dict)
    phase_times: Dict[str, float] = Field(default_factory=dict)      # seconds per phase
    # URLs already fetched/validated by local_http_fetch ("POST:<url>" marks
    # an executed POST form submission) — drives probe/validation dedup.
    probed_urls: List[str] = Field(default_factory=list)
    # Deterministic validation outcomes: [{"type": "flag_captured",
    # "value": "<flag>", "source": "<tool>", "evidence_ref": "<step id>"}]
    validation_results: List[Dict[str, Any]] = Field(default_factory=list)
    tool_selection_telemetry: Dict[str, Any] = Field(default_factory=dict)
    # V5.1: deterministic, provenance-bound retrieved CTF credentials/answers:
    # [{"type": "credential_retrieved"|"answer_retrieved", "kind": "password",
    #   "value": "<secret>", "source_tool": "<tool>",
    #   "evidence_ref": "step-<id>", "step_description": "...",
    #   "target": "<mission target>"}] — captured ONLY from canonical
    # retrieval phrasing in raw tool output; the value is redacted at every
    # serialization boundary (WS payloads, reports, audit, memory).
    credential_results: List[Dict[str, Any]] = Field(default_factory=list)
    # ── P4-D1: model selected by the provider router (recorded at plan time) ──
    model_selected: str = ""
    # ── P6-B: structured application facts per evidence item ──
    application_facts: Dict[str, Any] = Field(default_factory=dict)
    # P6-B: decoy-hit counter for candidate priority damping (bounded floor)
    candidate_decoy_hits: Dict[str, int] = Field(default_factory=dict)
    # ── P8: bounded validation control ──
    # Per-candidate validation budget tracker, keyed by "category|target":
    # {"attempts", "strategy_uses", "informative_results", "null_results",
    #  "error_results", "time_spent", "confidence_track", "abandoned",
    #  "abandoned_reason", "escalated", "escalated_attempts",
    #  "last_result_class", "last_tool"}
    candidate_validation: Dict[str, Any] = Field(default_factory=dict)
    # Telemetry: bounded, redactable records of every validation decision.
    # [{"candidate", "category", "target", "phase", "attempt", "strategy",
    #   "tool", "result_class", "new_evidence", "confidence_before",
    #   "confidence_after", "repetition_detected", "time_spent",
    #   "time_remaining", "decision", "reason"}]
    validation_events: List[Dict[str, Any]] = Field(default_factory=list)
    # ── P9: generic surface registry (discovered vs tested vs untested) ──
    # Keyed by "host|path": {"path", "host", "value_class", "value_score",
    #  "discovered_by", "evidence_refs", "test_history", "probed",
    #  "failed_tests", "negative_verdicts", "decoy_hits", "first_seen",
    #  "last_tested", "informative_tests"}
    surfaces: Dict[str, Any] = Field(default_factory=dict)
    # Telemetry: bounded, redactable records of every surface registry
    # change. [{"event": "discovered|updated|tested", "surface", "path",
    #   "value_class", "priority", "step_id", "tool"}]
    surface_events: List[Dict[str, Any]] = Field(default_factory=list)
    # ── Phase 3: deterministic strategy telemetry ──
    # Bounded, redactable records of every StrategyEngine ranking
    # (strategy_engine.py). [{"strategy_id", "category",
    #   "target_surface_ids", "score", "objective_relevance", ...}]
    strategy_events: List[Dict[str, Any]] = Field(default_factory=list)
    # ── Phase 1: deterministic evidence-derived target profile ──
    # Cached TargetProfile (target_profile.py). Pure/derived: never an
    # execution path, never proof. Isolated per mission state.
    target_profile: Optional[Any] = None
    # ── Phase 4: CTF objective engine state ──
    # The mission's deterministic CTFObjective (ctf_objective.py). Never an
    # execution path; completion still requires the existing deterministic
    # flag/credential/vulnerability verification gates.
    ctf_objective: Optional[CTFObjective] = None
    # Telemetry: bounded, redactable records of every objective transition.
    # [{"event": "objective_created|progressed|blocked|candidate_detected|"
    #   "evidence_added|flag_candidate|verified|failed",
    #   "objective_id", "objective_type", "progress_before", "progress_after",
    #   "related_surface_ids", "related_candidate_id", "evidence_ids", "reason"}]
    objective_events: List[Dict[str, Any]] = Field(default_factory=list)
    # ── Phase 5: bounded browser observation state ──
    # Structured, metadata-only observations produced by the gate-integrated
    # "browser_observe" capability (browser_intelligence.py). Never an
    # execution path, never proof; cookie values never leave the browser.
    browser_observations: List[Any] = Field(default_factory=list)
    # Bounded per-mission browser telemetry: {"pages_visited", "requests",
    # "seconds", "observations", "dedup_skipped", "api_surfaces",
    # "parameter_names", "technologies", "console_events", "last_error",
    # "exhausted"} — drives the deterministic BROWSER_BUDGET guard.
    browser_telemetry: Dict[str, Any] = Field(default_factory=dict)
    # ── Phase 6: deterministic attack-chain reasoning ──
    # Bounded, evidence-backed chains (attack_chain.py). Pure planning
    # state: NEVER an execution path — the engine cannot call any tool or
    # gate; the planner may only rank candidates/strategies using it.
    attack_chains: List[AttackChain] = Field(default_factory=list)
    # Telemetry: bounded, redactable records of every chain transition.
    # [{"event": "attack_chain_created|updated|selected|blocked|succeeded|"
    #   "refuted|abandoned", "mission_id", "chain_id", "objective_id",
    #   "node_ids", "edge_ids", "confidence", "score", "reason",
    #   "evidence_ids", "time_remaining"}]
    attack_chain_events: List[Dict[str, Any]] = Field(default_factory=list)
    # ── Phase 7: state-aware investigation engine ──
    # Deterministic investigation frontier + depth metrics (investigation.py).
    # Pure planning state: {"frontier": {...}, "depth": {...}, "conversions":
    # {...}, ...}. Never an execution path.
    investigation_metrics: Dict[str, Any] = Field(default_factory=dict)
    # Bounded, redactable investigation telemetry:
    # [{"event": "investigation_cycle_started|investigation_cycle_completed|"
    #   "surface_discovered|surface_explored|candidate_created|"
    #   "objective_created|objective_queued|objective_blocked|"
    #   "objective_completed|evidence_collected|frontier_updated|"
    #   "validation_started|validation_completed|finding_validated", ...}]
    investigation_events: List[Dict[str, Any]] = Field(default_factory=list)
    # Timestamp (state clock) at which initial reconnaissance was considered
    # complete (first frontier snapshot with >= RECON_COMPLETE_SURFACES
    # discovered surfaces). Evidence/candidates created after this moment are
    # counted as post-recon discovery (the feedback-loop metric).
    recon_completed_at: float = 0.0
    # ── P15: semantic-strategy health (mission-wide) ──
    # {strategy_class: {"timeouts", "errors", "first_timeout_ts",
    #   "last_net_new_evidence_ts"}} — a strategy class that keeps getting
    # step-budget-killed without producing value is suppressed for NEW
    # candidates too (per-candidate budgets cannot see cross-candidate doom).
    strategy_health: Dict[str, Any] = Field(default_factory=dict)
    # ── P16: adaptive per-(tool,path) suppression ──
    # {f"{tool}|{path}": {"streak": n, "last_value_ts": t}} — consecutive
    # valueless results (NO_SIGNAL/DENIED/ERROR) from the SAME tool against
    # the SAME path. At ADAPTIVE_SUPPRESS_THRESHOLD the planner refuses
    # further identical actions deterministically (the observed "/api x3"
    # loop).
    tool_path_results: Dict[str, Any] = Field(default_factory=dict)
    # ── P17: session token vault (same-host authenticated requests) ──
    # {host(netloc): {"Authorization"|"Cookie": header_value}} — captured
    # ONLY from deterministic auth-response patterns, injected ONLY into
    # local_http_fetch requests to the SAME host. EXCLUDED from every
    # serialization (model_dump) so values can never reach reports/WS/audit.
    token_vault: Dict[str, Any] = Field(default_factory=dict, exclude=True)
    persona_vault: Dict[str, Any] = Field(default_factory=dict, exclude=True)
    persona_profiles: Dict[str, Any] = Field(default_factory=dict)
    # ── ARCHITECTURE: persistent semantic task records (RULE 7) ──
    # Keyed by semantic dedup key. The planner consults this record BEFORE
    # enqueueing so a task that already succeeded, errored, or produced
    # meaningful negative evidence is not re-enqueued without an explicit
    # reason. Retry decisions are based on the typed ``last_outcome_class``.
    task_records: Dict[str, Any] = Field(default_factory=dict)
    # ── ARCHITECTURE: bounded score-mutation event log (RULE 6) ──
    # The ObjectiveScoreUpdater is the ONLY producer. Each event is a
    # redacted record of the production outcome that caused a score change
    # so the benchmark can prove which event moved each score.
    score_events: List[Dict[str, Any]] = Field(default_factory=list)
    # ── ARCHITECTURE: validator results (RULE 3 / RULE 13) ──
    # Bounded redacted record of every deterministic validator run. Only
    # entries with ``result_class == "CONFIRMED"`` can promote a finding
    # to CONFIRMED. Bounded to a small size to keep state serialization
    # cheap; the per-finding validator_id / validation_evidence_refs on
    # the Finding object is the durable provenance pointer.
    validator_results: List[Dict[str, Any]] = Field(default_factory=list)
    validator_records: Dict[str, Any] = Field(default_factory=dict)
    # ── ARCHITECTURE: typed task retry policy (RULE 8) ──
    # Per-semantic-key retry bookkeeping so a tool/usage error is repaired
    # and a 403 is preserved as target evidence rather than blindly
    # re-attempted. Reads by the planner pre-enqueue and the
    # ObjectiveScoreUpdater.
    retry_policy: Dict[str, Any] = Field(default_factory=dict)
    # ── ARCHITECTURE: typed hypothesis mirror (RULE 5) ──
    # Every live PotentialFinding is mirrored here as a typed Hypothesis
    # (dict form) so the benchmark diagnostics, plateau guard, and
    # runtime trace observe the explicit OPEN/TESTING/VALIDATED lifecycle
    # in addition to the legacy ``state.hypotheses`` list.
    hypotheses_v2: List[Dict[str, Any]] = Field(default_factory=list)
    # ── Phase 7 fix: target-behavioral signals ──
    # {"SOFT_200_DETECTED": {"hosts": [...], "hits", "status", "size",
    #  "tools": [...]}} — recorded when wordlist-scanner output shows the
    # dominant identical-fingerprint signature of a soft-200 SPA; drives
    # deterministic suspension of directory enumeration for that host.
    behavioral_signals: Dict[str, Any] = Field(default_factory=dict)
    # ── Phase 7 fix: JS entry-bundle mining bookkeeping ──
    # Bundle URLs already fetched for REST-route mining this mission
    # (bounded by _JS_BUNDLE_MAX_PER_MISSION in validation.py).
    js_bundles_mined: List[str] = Field(default_factory=list)
    # ── AegisScore / Sections 1-17: reasoning-architecture state ──
    # Optional semantic task ledger (Section 1). Built lazily by the
    # planner; not part of legacy state. Excluded from serialization
    # so tests that compare plain dicts don't observe it.
    semantic_task_ledger: Optional[Any] = Field(default=None, exclude=True)
    # Optional typed asset graph (Section 4).
    asset_graph: Optional[Any] = Field(default=None, exclude=True)
    # Optional hypothesis engine (Sections 7-8).
    hypothesis_engine: Optional[Any] = Field(default=None, exclude=True)
    # Counters maintained by the representation validator (Section 3).
    content_type_mismatches: List[Dict[str, Any]] = Field(default_factory=list)
    # Per-mission family history for the capability ranker (Sections 5-6).
    capability_family_history: Dict[str, Dict[str, int]] = Field(default_factory=dict)
    # Low/high information task counts (computed on demand by telemetry).
    low_information_task_count: int = 0
    high_information_task_count: int = 0
    # Hypotheses created by the hypothesis engine (mirror of state.hypotheses
    # but in the new schema). Populated when the engine is attached.
    hypothesis_v2_mirror: List[Dict[str, Any]] = Field(default_factory=list)

    # ── Rule 1/12: capability-admission ledgers attached on first use ──
    # The admission layer lazily attaches its in-memory ledgers to the
    # state object. Pydantic would normally reject the assignment; we
    # declare ``extra = "allow"`` so the architectural boundary can
    # evolve without touching every model schema.
    semantic_task_ledger: Optional[Any] = None
    asset_graph: Optional[Any] = None
    hypothesis_engine: Optional[Any] = None
    deferred_task_ledger: Optional[Any] = None
    capability_cooldown_ledger: Optional[Any] = None
    representation_feedback_ledger: Optional[Any] = None
    admission_decisions: Optional[List[Any]] = None
    admitted_tasks: Optional[List[Any]] = None
    candidate_comparisons: Optional[List[Any]] = None
    # ── Additive Hardening: benchmark metadata isolation ──
    benchmark_metadata_encountered: List[Dict[str, Any]] = Field(default_factory=list)
    # ── Additive Hardening: autonomous execution pass ──
    auth_contexts: Dict[str, Any] = Field(default_factory=dict)
    tool_failure_telemetry: Dict[str, Any] = Field(default_factory=dict)
    root_cause_groups: Dict[str, List[str]] = Field(default_factory=dict)
    soft404_baselines: Dict[str, Any] = Field(default_factory=dict)
    information_gain_history: List[Dict[str, Any]] = Field(default_factory=list)
    research_ready: bool = False
    benchmark_extended_telemetry: Dict[str, Any] = Field(default_factory=dict)
    validator_lifecycle_events: List[Dict[str, Any]] = Field(default_factory=list)
    security_memory: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"

    def model_dump(self, **kwargs):
        """Pydantic v2 override — serialize the in-memory admission
        ledgers into JSON-compatible dicts so the WS frame survives.

        The ledgers expose ``diagnostics()``; we use that as the
        serialised representation. Telemetry consumers that need the
        full record list call :func:`app.nexus.telemetry.aggregate`
        on the state directly.
        """
        out = super().model_dump(**kwargs)
        for field in (
            "semantic_task_ledger",
            "asset_graph",
            "hypothesis_engine",
            "deferred_task_ledger",
            "capability_cooldown_ledger",
            "representation_feedback_ledger",
        ):
            v = out.get(field)
            if v is None:
                continue
            diag = getattr(v, "diagnostics", None)
            if callable(diag):
                try:
                    out[field] = diag()
                    continue
                except Exception:
                    pass
            # Fallback: drop to None so the WS frame is JSON-safe.
            out[field] = None
        return out


class ChainNode(BaseModel):
    """Phase 6: one node of the deterministic attack-chain graph.

    node_id is a stable identity key ("surface:<registry key>",
    "candidate:<category|target>", "finding:<finding id>",
    "objective:<objective id>") so chains survive regeneration.
    """

    node_id: str
    node_type: Literal["SURFACE", "CANDIDATE", "FINDING", "OBJECTIVE"] = "SURFACE"
    label: str = ""
    status: str = "PROPOSED"          # PROPOSED|PARTIALLY_SUPPORTED|READY|IN_PROGRESS|BLOCKED|SUCCEEDED|REFUTED|ABANDONED
    confidence: float = 0.5
    evidence_refs: List[str] = Field(default_factory=list)
    value_class: str = "regular"
    category: str = ""
    first_seen: float = 0.0
    last_updated: float = 0.0




class ModelDecision(BaseModel):
    model: Literal["e2b", "e4b"]
    reason: str
    complexity_score: int


class ExecutionResult(BaseModel):
    command: str
    stdout: str
    stderr: str
    return_code: int
    execution_time: float
