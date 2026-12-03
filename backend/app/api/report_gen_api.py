from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.core.deps import require_user
from app.core.tenant_context import TenantContext, require_workspace
from app.services.ctf_logger import _resolve_evidence_scope
from app.services.report_generator import _resolve_reports_scope, resolve_tenant_report_file

router = APIRouter(dependencies=[Depends(require_user)])


def _resolve_report_api_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    try:
        org_id, ws_id = _resolve_reports_scope(
            organization_id=organization_id,
            workspace_id=workspace_id,
            ctx=ctx,
        )
        return _resolve_evidence_scope(
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    except ValueError as e:
        msg = str(e)
        if "EXPIRED" in msg or ("REQUIRED" in msg and "CONTEXT" in msg):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=msg)
        if "WORKSPACE_REQUIRED" in msg or "ORGANIZATION_REQUIRED" in msg:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)


class GenerateReportRequest(BaseModel):
    findings_json: str = "[]"
    title: str = "Security Assessment Report"
    fmt: str = "md"
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


class EvidenceReportRequest(BaseModel):
    evidence_log_path: str = ""
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


@router.post("/report/generate")
async def generate_report(
    req: GenerateReportRequest,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.report_generator import generate_report

    org_id, ws_id = _resolve_report_api_scope(ctx, req.organization_id, req.workspace_id)
    result = await generate_report(
        req.findings_json,
        req.title,
        req.fmt,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )
    return {"result": result}


@router.post("/report/evidence")
async def generate_evidence_report(
    req: EvidenceReportRequest,
    ctx: TenantContext = Depends(require_workspace),
):
    from app.services.report_generator import generate_evidence_report

    org_id, ws_id = _resolve_report_api_scope(ctx, req.organization_id, req.workspace_id)
    try:
        result = await generate_evidence_report(
            req.evidence_log_path,
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    except ValueError as e:
        msg = str(e)
        if "CROSS_TENANT_DENIED" in msg or "MISMATCH" in msg:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
    return {"result": result}


@router.get("/report/list")
async def list_reports(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    import json
    from app.services.report_generator import list_reports as get_reports

    org_id, ws_id = _resolve_report_api_scope(ctx, organization_id, workspace_id)
    raw = get_reports(organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
        return {"reports": data.get("reports", [])}
    except Exception:
        return {"reports": []}


@router.get("/report/download/{filename}")
async def download_report(
    filename: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_report_api_scope(ctx, organization_id, workspace_id)
    try:
        file_path = resolve_tenant_report_file(
            filename,
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    except ValueError as e:
        msg = str(e)
        if "INVALID_REPORT_FORMAT" in msg:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid report file format")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)

    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")

    safe_name = file_path.name
    media_type = (
        "text/markdown"
        if safe_name.endswith(".md")
        else "text/html" if safe_name.endswith(".html") else "application/octet-stream"
    )
    return FileResponse(path=str(file_path), filename=safe_name, media_type=media_type)

