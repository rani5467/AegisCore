from app.core.rate_limiter import limiter
from fastapi import APIRouter, Request, Depends, HTTPException, status
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user, require_admin
from app.core.tenant_context import TenantContext, require_workspace

router = APIRouter(dependencies=[Depends(require_user)])

# D-9: process lifecycle control (terminate/pause/resume) is admin-only —
# these endpoints map 1:1 onto signals against service-spawned PIDs.
_signal_router = APIRouter(dependencies=[Depends(require_admin)])


def _resolve_process_api_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    if not ctx.organization_id or not str(ctx.organization_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if not ctx.workspace_id or not str(ctx.workspace_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_WORKSPACE_REQUIRED: Active workspace context required",
        )
    org_id = str(ctx.organization_id).strip()
    ws_id = str(ctx.workspace_id).strip()
    if organization_id is not None and str(organization_id).strip() != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit organization_id does not match active TenantContext",
        )
    if workspace_id is not None and str(workspace_id).strip() != ws_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit workspace_id does not match active TenantContext",
        )
    return org_id, ws_id

class CommandRequest(BaseModel):
    command: str
    task_id: Optional[str] = None
    use_cache: bool = True
    timeout: Optional[int] = None

class ScalingConfig(BaseModel):
    enabled: Optional[bool] = None
    cpu_high: Optional[int] = None
    mem_high: Optional[int] = None
    cpu_low: Optional[int] = None
    mem_low: Optional[int] = None

class ScalePoolRequest(BaseModel):
    count: int

class ProcessTriageRequest(BaseModel):
    pid: int = 0
    name: str = ""
    command: str = ""
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    user: str = ""

class ProcessQueryRequest(BaseModel):
    query: str

class ProcessExportRequest(BaseModel):
    format: str = "markdown"


@router.post("/processes/ai-triage")
@limiter.limit("60/minute")
async def process_ai_triage(
    req: ProcessTriageRequest,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_ai_service import triage_process
    return triage_process(
        pid=req.pid,
        name=req.name,
        cmdline=req.command,
        cpu_percent=req.cpu_percent,
        memory_percent=req.memory_percent,
        user=req.user,
        organization_id=org_id,
        workspace_id=ws_id,
    )


@router.get("/processes/ai-scan")
@limiter.limit("60/minute")
async def process_ai_scan(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_ai_service import scan_process_fleet
    return scan_process_fleet(organization_id=org_id, workspace_id=ws_id)


@router.post("/processes/ai-query")
@limiter.limit("60/minute")
async def process_ai_query(
    req: ProcessQueryRequest,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_ai_service import query_processes_natural_language
    return query_processes_natural_language(req.query, organization_id=org_id, workspace_id=ws_id)


@router.post("/processes/export")
@limiter.limit("60/minute")
async def process_export(
    req: ProcessExportRequest,
    request: Request,
    format: str = "markdown",
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from fastapi.responses import Response
    from app.services.process_ai_service import generate_process_audit_report
    fmt = format or req.format or "markdown"
    content = generate_process_audit_report(format=fmt, organization_id=org_id, workspace_id=ws_id)
    if fmt == "markdown":
        return Response(content=content, media_type="text/markdown; charset=utf-8")
    return {"status": "success", "report": content}


@router.get("/processes/list")
@limiter.limit("60/minute")
async def list_processes(
    request: Request,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx, organization_id, workspace_id)
    from app.services.process_manager_service import list_active_processes
    processes = list_active_processes(organization_id=org_id, workspace_id=ws_id)
    return {"processes": processes, "count": len(processes)}

@router.get("/processes/status/{pid}")
@limiter.limit("60/minute")
async def process_status(
    pid: int,
    request: Request,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx, organization_id, workspace_id)
    from app.services.process_manager_service import get_process_status
    result = get_process_status(pid, organization_id=org_id, workspace_id=ws_id)
    if result is None:
        return {"error": f"Process {pid} not found"}
    return result

@_signal_router.post("/processes/terminate/{pid}")
@limiter.limit("60/minute")
async def terminate_process(
    pid: int,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import terminate_process
    return terminate_process(pid, organization_id=org_id, workspace_id=ws_id)

@_signal_router.post("/processes/pause/{pid}")
@limiter.limit("60/minute")
async def pause_process(
    pid: int,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import pause_process
    return pause_process(pid, organization_id=org_id, workspace_id=ws_id)

@_signal_router.post("/processes/resume/{pid}")
@limiter.limit("60/minute")
async def resume_process(
    pid: int,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import resume_process
    return resume_process(pid, organization_id=org_id, workspace_id=ws_id)

@router.get("/processes/dashboard")
@limiter.limit("60/minute")
async def process_dashboard(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import get_dashboard
    return get_dashboard(organization_id=org_id, workspace_id=ws_id)

@router.post("/process/execute-async")
@limiter.limit("60/minute")
async def execute_async(
    req: CommandRequest,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    _resolve_process_api_scope(ctx)
    raise HTTPException(status_code=410, detail="process/execute-async has been disabled for security (removed remote command execution surface)")

@router.get("/process/get-task-result/{task_id}")
@limiter.limit("60/minute")
async def get_task_result(
    task_id: str,
    request: Request,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx, organization_id, workspace_id)
    from app.services.process_manager_service import get_async_task_result
    result = get_async_task_result(task_id, organization_id=org_id, workspace_id=ws_id)
    if result is None:
        return {"status": "pending", "task_id": task_id}
    return result

@_signal_router.get("/process/pool-stats")
@limiter.limit("60/minute")
async def pool_stats(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import get_pool_stats
    return get_pool_stats()

@router.get("/process/cache-stats")
@limiter.limit("60/minute")
async def cache_stats(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import get_cache_stats
    return get_cache_stats(organization_id=org_id, workspace_id=ws_id)

@router.post("/process/clear-cache")
@limiter.limit("60/minute")
async def clear_cache(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import clear_process_cache
    return clear_process_cache(organization_id=org_id, workspace_id=ws_id)

@router.get("/process/resource-usage")
@limiter.limit("60/minute")
async def resource_usage(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import get_resource_usage
    return get_resource_usage(organization_id=org_id, workspace_id=ws_id)

@router.get("/process/performance-dashboard")
@limiter.limit("60/minute")
async def performance_dashboard(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import get_performance_dashboard
    return get_performance_dashboard(organization_id=org_id, workspace_id=ws_id)

@_signal_router.post("/process/terminate-gracefully/{pid}")
@limiter.limit("60/minute")
async def terminate_gracefully(
    pid: int,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import terminate_process_gracefully
    return terminate_process_gracefully(pid, organization_id=org_id, workspace_id=ws_id)

@_signal_router.post("/process/auto-scaling")
@limiter.limit("60/minute")
async def auto_scaling(
    req: ScalingConfig,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import configure_auto_scaling
    return configure_auto_scaling(req.enabled, req.cpu_high, req.mem_high, req.cpu_low, req.mem_low)

@_signal_router.post("/process/scale-pool")
@limiter.limit("60/minute")
async def scale_pool(
    req: ScalePoolRequest,
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import manual_scale_pool
    return manual_scale_pool(req.count)

@router.get("/process/health-check")
@limiter.limit("60/minute")
async def process_health(
    request: Request,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_process_api_scope(ctx)
    from app.services.process_manager_service import health_check
    return health_check(organization_id=org_id, workspace_id=ws_id)
