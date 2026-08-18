from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])


class BountyScanRequest(BaseModel):
    target: str
    phases: str = ""


@router.post("/bugbounty/scan")
async def start_bug_bounty_scan(req: BountyScanRequest):
    from app.services.bug_bounty import run_bug_bounty_scan as bb_run, parse_bb_phases
    phase_list = parse_bb_phases(req.phases)
    result = await bb_run(req.target, phase_list)
    return result


@router.get("/bugbounty/phases")
async def list_bug_bounty_phases():
    from app.services.bug_bounty import BB_PHASES
    return {"phases": BB_PHASES}
