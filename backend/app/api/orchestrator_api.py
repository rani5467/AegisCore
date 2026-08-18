from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class AssessmentRequest(BaseModel):
    target: str
    focus: str = "web"

class PlanRequest(BaseModel):
    target: str
    focus: str = "web"


@router.post("/orchestrator/assessment")
async def orchestrator_assessment(req: AssessmentRequest):
    from app.services.orchestrator import run_full_assessment
    result = await run_full_assessment(req.target, req.focus)
    return {"result": result}


@router.get("/orchestrator/phases")
async def orchestrator_phases():
    from app.services.orchestrator import list_all_phases
    import json
    result = json.loads(list_all_phases())
    return {"phases": result}


@router.get("/orchestrator/phases/{phase_id}")
async def orchestrator_phase_detail(phase_id: str):
    from app.services.orchestrator import get_phase_detail
    import json
    result = json.loads(get_phase_detail(phase_id))
    return {"phase": result}


@router.post("/orchestrator/plan")
async def orchestrator_plan(req: PlanRequest):
    from app.services.orchestrator import get_assessment_plan
    import json
    result = json.loads(get_assessment_plan(req.target, req.focus))
    return {"plan": result}


@router.get("/orchestrator/roles")
async def orchestrator_roles():
    from app.services.orchestrator import PARTICIPANT_ROLES
    return {"roles": PARTICIPANT_ROLES}
