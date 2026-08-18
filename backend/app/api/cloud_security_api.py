from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class CloudAuditRequest(BaseModel):
    tool: str = ""
    target: str = ""
    flags: str = ""

class CloudDetectRequest(BaseModel):
    target: str

class CloudToolCheck(BaseModel):
    tool_name: str


@router.post("/cloud/audit")
async def run_cloud_audit(req: CloudAuditRequest):
    from app.services.cloud_security import run_cloud_audit as _run, CloudSecurityManager
    if not req.tool:
        mgr = CloudSecurityManager()
        return {"tools": mgr.get_available()}
    result = await _run(req.tool, req.target, req.flags)
    return {"result": result}


@router.get("/cloud/tools")
async def list_cloud_tools():
    from app.services.cloud_security import CloudSecurityManager
    mgr = CloudSecurityManager()
    return {"tools": mgr.get_available()}


@router.post("/cloud/check-tool")
async def check_cloud_tool(req: CloudToolCheck):
    from app.services.cloud_security import CloudSecurityManager
    mgr = CloudSecurityManager()
    return mgr.check_tool(req.tool_name)


@router.post("/cloud/detect-provider")
async def detect_cloud_provider(req: CloudDetectRequest):
    from app.services.cloud_security import detect_cloud_provider as _detect
    return {"target": req.target, "provider": _detect(req.target)}
