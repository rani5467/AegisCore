from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional, Literal


class MissionStep(BaseModel):
    id: int
    description: str
    tool: Optional[str] = None
    command: Optional[str] = None
    status: Literal["pending", "running", "done", "failed"] = "pending"
    output: Optional[str] = None
    findings: List[str] = Field(default_factory=list)
    outcome: Optional[Dict[str, Any]] = None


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


class Finding(BaseModel):
    id: str
    title: str
    category: str = "vulnerability"
    affected_asset: str
    severity: str = "info"
    confidence: float = 0.5
    evidence_refs: List[str] = Field(default_factory=list)
    validation_status: Literal["suspected", "confirmed", "rejected"] = "suspected"
    impact: Optional[str] = None
    remediation: str = ""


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


class MissionState(BaseModel):
    goal: str
    target: Optional[str] = None
    # Stage 0: unique per-mission identity namespacing tool-output memory
    # collections (set by run_mission; never shared across missions).
    mission_id: str = ""
    steps: List[MissionStep] = Field(default_factory=list)
    current_step: int = 0
    iteration: int = 0
    max_iterations: int = 25
    status: Literal["planning", "executing", "observing", "reflecting", "complete", "failed", "incomplete"] = "planning"
    evidence: List[str] = Field(default_factory=list)
    evidence_items: List[EvidenceItem] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    discovered_services: List[str] = Field(default_factory=list)
    strategy_plateaus: List[Dict[str, Any]] = Field(default_factory=list)
    plateau_streak: int = 0
    stopped_reason: str = ""
    report: str = ""
    failed_commands: List[str] = Field(default_factory=list)
    flags_captured: List[str] = Field(default_factory=list)
    completed_objectives: List[str] = Field(default_factory=list)
    start_time: float = 0.0
    max_duration: float = 600.0  # 10 minutes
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
    tool_durations: Dict[str, float] = Field(default_factory=dict)   # cumulative seconds
    tool_attempts: Dict[str, int] = Field(default_factory=dict)
    phase_times: Dict[str, float] = Field(default_factory=dict)      # seconds per phase
    # URLs already fetched/validated by local_http_fetch ("POST:<url>" marks
    # an executed POST form submission) — drives probe/validation dedup.
    probed_urls: List[str] = Field(default_factory=list)
    # Deterministic validation outcomes: [{"type": "flag_captured",
    # "value": "<flag>", "source": "<tool>", "evidence_ref": "<step id>"}]
    validation_results: List[Dict[str, Any]] = Field(default_factory=list)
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
    ctf_objective: Optional[Any] = None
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
    attack_chains: List[Any] = Field(default_factory=list)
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