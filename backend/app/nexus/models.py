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


class MissionState(BaseModel):
    goal: str
    target: Optional[str] = None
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
                             "CONFIRMATION", "REPORT"] = "RECON"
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
    # ── P4-D1: model selected by the provider router (recorded at plan time) ──
    model_selected: str = ""
    # ── P6-B: structured application facts per evidence item ──
    application_facts: Dict[str, Any] = Field(default_factory=dict)
    # P6-B: decoy-hit counter for candidate priority damping (bounded floor)
    candidate_decoy_hits: Dict[str, int] = Field(default_factory=dict)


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