from app.core.rate_limiter import limiter
from fastapi import APIRouter, Request, Request, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user, require_admin

router = APIRouter(dependencies=[Depends(require_user)])

# D-9: process lifecycle control (terminate/pause/resume) is admin-only —
# these endpoints map 1:1 onto signals against service-spawned PIDs.
_signal_router = APIRouter(dependencies=[Depends(require_admin)])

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

@router.get("/processes/list")
@limiter.limit("60/minute")
async def list_processes(request: Request):
    from app.services.process_manager_service import list_active_processes
    processes = list_active_processes()
    return {"processes": processes, "count": len(processes)}

@router.get("/processes/status/{pid}")
@limiter.limit("60/minute")
async def process_status(pid: int, request: Request):
    from app.services.process_manager_service import get_process_status
    result = get_process_status(pid)
    if result is None:
        return {"error": f"Process {pid} not found"}
    return result

@_signal_router.post("/processes/terminate/{pid}")
@limiter.limit("60/minute")
async def terminate_process(pid: int, request: Request):
    from app.services.process_manager_service import terminate_process
    return terminate_process(pid)

@_signal_router.post("/processes/pause/{pid}")
@limiter.limit("60/minute")
async def pause_process(pid: int, request: Request):
    from app.services.process_manager_service import pause_process
    return pause_process(pid)

@_signal_router.post("/processes/resume/{pid}")
@limiter.limit("60/minute")
async def resume_process(pid: int, request: Request):
    from app.services.process_manager_service import resume_process
    return resume_process(pid)

@router.get("/processes/dashboard")
@limiter.limit("60/minute")
async def process_dashboard(request: Request):
    from app.services.process_manager_service import get_dashboard
    return get_dashboard()

@router.post("/process/execute-async")
@limiter.limit("60/minute")
async def execute_async(req: CommandRequest, request: Request):
    raise HTTPException(status_code=410, detail="process/execute-async has been disabled for security (removed remote command execution surface)")

@router.get("/process/get-task-result/{task_id}")
@limiter.limit("60/minute")
async def get_task_result(task_id: str, request: Request):
    from app.services.process_manager_service import get_async_task_result
    result = get_async_task_result(task_id)
    if result is None:
        return {"status": "pending", "task_id": task_id}
    return result

@router.get("/process/pool-stats")
@limiter.limit("60/minute")
async def pool_stats(request: Request):
    from app.services.process_manager_service import get_pool_stats
    return get_pool_stats()

@router.get("/process/cache-stats")
@limiter.limit("60/minute")
async def cache_stats(request: Request):
    from app.services.process_manager_service import get_cache_stats
    return get_cache_stats()

@router.post("/process/clear-cache")
@limiter.limit("60/minute")
async def clear_cache(request: Request):
    from app.services.process_manager_service import clear_process_cache
    return clear_process_cache()

@router.get("/process/resource-usage")
@limiter.limit("60/minute")
async def resource_usage(request: Request):
    from app.services.process_manager_service import get_resource_usage
    return get_resource_usage()

@router.get("/process/performance-dashboard")
@limiter.limit("60/minute")
async def performance_dashboard(request: Request):
    from app.services.process_manager_service import get_performance_dashboard
    return get_performance_dashboard()

@_signal_router.post("/process/terminate-gracefully/{pid}")
@limiter.limit("60/minute")
async def terminate_gracefully(pid: int, request: Request):
    from app.services.process_manager_service import terminate_process_gracefully
    return terminate_process_gracefully(pid)

@router.post("/process/auto-scaling")
@limiter.limit("60/minute")
async def auto_scaling(req: ScalingConfig, request: Request):
    from app.services.process_manager_service import configure_auto_scaling
    return configure_auto_scaling(req.enabled, req.cpu_high, req.mem_high, req.cpu_low, req.mem_low)

@router.post("/process/scale-pool")
@limiter.limit("60/minute")
async def scale_pool(req: ScalePoolRequest, request: Request):
    from app.services.process_manager_service import manual_scale_pool
    return manual_scale_pool(req.count)

@router.get("/process/health-check")
@limiter.limit("60/minute")
async def process_health(request: Request):
    from app.services.process_manager_service import health_check
    return health_check()
