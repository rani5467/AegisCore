import json
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user
from app.core.tenant_context import TenantContext, require_workspace
from app.services.collaboration import _resolve_collaboration_scope

router = APIRouter(dependencies=[Depends(require_user)])


def _resolve_api_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    try:
        return _resolve_collaboration_scope(
            organization_id=organization_id,
            workspace_id=workspace_id,
            ctx=ctx,
        )
    except ValueError as e:
        msg = str(e)
        if "EXPIRED" in msg or ("REQUIRED" in msg and "CONTEXT" in msg):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=msg)
        if "WORKSPACE_REQUIRED" in msg or "ORGANIZATION_REQUIRED" in msg:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)


class ShareFindingRequest(BaseModel):
    title: str
    content: str
    source: str = "manual"
    tags: str = ""
    severity: str = "info"
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


class UpdateFindingRequest(BaseModel):
    finding_id: str
    title: str = ""
    content: str = ""
    severity: str = ""
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


class DeleteFindingRequest(BaseModel):
    finding_id: str
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


@router.post("/collaboration/share")
async def share_finding(
    req: ShareFindingRequest,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.collaboration import share_finding

    org_id, ws_id = _resolve_api_scope(ctx, req.organization_id, req.workspace_id)
    result = share_finding(
        req.title,
        req.content,
        req.source,
        req.tags,
        req.severity,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )
    return {"result": result}


@router.get("/collaboration/findings")
async def get_shared_findings(
    tag: str = "",
    severity: str = "",
    source: str = "",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.collaboration import get_shared_findings

    org_id, ws_id = _resolve_api_scope(ctx, organization_id, workspace_id)
    return {
        "findings": get_shared_findings(
            tag,
            severity,
            source,
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    }


@router.get("/collaboration/findings/{finding_id}")
async def get_shared_finding(
    finding_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.collaboration import get_shared_finding

    org_id, ws_id = _resolve_api_scope(ctx, organization_id, workspace_id)
    result = get_shared_finding(
        finding_id,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )
    parsed = json.loads(result)
    if isinstance(parsed, dict) and parsed.get("error"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding {finding_id} not found",
        )
    return {"result": result}


@router.post("/collaboration/findings/update")
async def update_shared_finding(
    req: UpdateFindingRequest,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.collaboration import update_shared_finding

    org_id, ws_id = _resolve_api_scope(ctx, req.organization_id, req.workspace_id)
    result = update_shared_finding(
        req.finding_id,
        req.title,
        req.content,
        req.severity,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )
    parsed = json.loads(result)
    if isinstance(parsed, dict) and parsed.get("error"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding {req.finding_id} not found",
        )
    return {"result": result}


@router.post("/collaboration/findings/delete")
async def delete_shared_finding(
    req: DeleteFindingRequest,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.collaboration import delete_shared_finding

    org_id, ws_id = _resolve_api_scope(ctx, req.organization_id, req.workspace_id)
    result = delete_shared_finding(
        req.finding_id,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )
    parsed = json.loads(result)
    if isinstance(parsed, dict) and not parsed.get("success", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding {req.finding_id} not found",
        )
    return {"result": result}


@router.get("/collaboration/stats")
async def get_collaboration_stats(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.collaboration import get_collaboration_stats

    org_id, ws_id = _resolve_api_scope(ctx, organization_id, workspace_id)
    return {
        "stats": get_collaboration_stats(
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    }
