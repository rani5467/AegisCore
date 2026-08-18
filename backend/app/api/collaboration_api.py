from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class ShareFindingRequest(BaseModel):
    title: str
    content: str
    source: str = "manual"
    tags: str = ""
    severity: str = "info"

class UpdateFindingRequest(BaseModel):
    finding_id: str
    title: str = ""
    content: str = ""
    severity: str = ""

class DeleteFindingRequest(BaseModel):
    finding_id: str


@router.post("/collaboration/share")
async def share_finding(req: ShareFindingRequest):
    from app.services.collaboration import share_finding
    result = share_finding(req.title, req.content, req.source, req.tags, req.severity)
    return {"result": result}


@router.get("/collaboration/findings")
async def get_shared_findings(tag: str = "", severity: str = "", source: str = ""):
    from app.services.collaboration import get_shared_findings
    return {"findings": get_shared_findings(tag, severity, source)}


@router.get("/collaboration/findings/{finding_id}")
async def get_shared_finding(finding_id: str):
    from app.services.collaboration import get_shared_finding
    result = get_shared_finding(finding_id)
    return {"result": result}


@router.post("/collaboration/findings/update")
async def update_shared_finding(req: UpdateFindingRequest):
    from app.services.collaboration import update_shared_finding
    result = update_shared_finding(req.finding_id, req.title, req.content, req.severity)
    return {"result": result}


@router.post("/collaboration/findings/delete")
async def delete_shared_finding(req: DeleteFindingRequest):
    from app.services.collaboration import delete_shared_finding
    result = delete_shared_finding(req.finding_id)
    return {"result": result}


@router.get("/collaboration/stats")
async def get_collaboration_stats():
    from app.services.collaboration import get_collaboration_stats
    return {"stats": get_collaboration_stats()}
