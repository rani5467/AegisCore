from typing import List, Optional
from pydantic import BaseModel, Field, field_validator
import re


class MissionStepModel(BaseModel):
    description: str = Field(..., min_length=3, max_length=500)
    tool: str = Field(..., min_length=1, max_length=100)
    command: str = Field(..., min_length=1, max_length=2000)

    @field_validator("command")
    @classmethod
    def command_no_placeholders(cls, v: str) -> str:
        import re
        # Match as whole words only, not substrings (avoids matching "target=" in Python code)
        v_upper = v.upper()
        if re.search(r'\b<TARGET>\b|\b<IP>\b|\b<PORT>\b', v_upper):
            raise ValueError("Command contains placeholder like <TARGET>. Use actual values.")
        if re.search(r'(?<!\-)\bTARGET\b', v_upper) and "TARGET=" not in v_upper and "TARGET:" not in v_upper:
            raise ValueError("Command contains placeholder 'TARGET'. Use actual values.")
        if "CHANGE_ME" in v_upper.split():
            raise ValueError("Command contains placeholder 'CHANGE_ME'. Use actual values.")
        return v


class MissionPlan(BaseModel):
    steps: List[MissionStepModel] = Field(..., min_length=2, max_length=20)


class ReflectionResult(BaseModel):
    mission_complete: bool
    reasoning: str = Field(..., min_length=5, max_length=2000)
    new_steps: Optional[List[MissionStepModel]] = None
    decision: str = "continue"
    next_capability: Optional[str] = None
    arguments: List[str] = Field(default_factory=list)
    objective: Optional[str] = None
    expected_evidence: Optional[str] = None

    @field_validator("reasoning")
    @classmethod
    def reasoning_not_empty(cls, v: str) -> str:
        if len(v.strip()) < 5:
            raise ValueError("Reasoning must be at least 5 characters")
        return v


class ObserverFindings(BaseModel):
    findings: List[str] = Field(..., min_length=1, max_length=20)

    @field_validator("findings")
    @classmethod
    def findings_not_empty(cls, v: List[str]) -> List[str]:
        return [f for f in v if f.strip()] or ["No actionable intelligence"]


class ToolOutput(BaseModel):
    status: str = Field(default="unknown", pattern=r"^(success|partial|timeout|error|blocked|security_violation|not_installed)$")
    output: str = Field(default="")
    tool: Optional[str] = None
    returncode: Optional[int] = None
