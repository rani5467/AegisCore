from pydantic import BaseModel, Field
from typing import List, Optional, Literal

class MissionStep(BaseModel):
    id: int
    description: str
    tool: Optional[str] = None
    command: Optional[str] = None
    status: Literal["pending", "running", "done", "failed"] = "pending"
    output: Optional[str] = None
    findings: List[str] = Field(default_factory=list)

class MissionState(BaseModel):
    goal: str
    target: Optional[str] = None
    steps: List[MissionStep] = Field(default_factory=list)
    current_step: int = 0
    iteration: int = 0
    max_iterations: int = 25
    status: Literal["planning", "executing", "observing", "reflecting", "complete", "failed"] = "planning"
    evidence: List[str] = Field(default_factory=list)
    failed_commands: List[str] = Field(default_factory=list)
    flags_captured: List[str] = Field(default_factory=list)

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
