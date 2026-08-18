from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class LinuxPEScanRequest(BaseModel):
    target_ip: str = "127.0.0.1"


@router.post("/linux-pe/suid")
async def linux_pe_suid():
    from app.services.linux_pe import run_linux_pe_suid
    result = await run_linux_pe_suid()
    return {"result": result}


@router.post("/linux-pe/kernel")
async def linux_pe_kernel():
    from app.services.linux_pe import run_linux_pe_kernel
    result = await run_linux_pe_kernel()
    return {"result": result}


@router.post("/linux-pe/cron")
async def linux_pe_cron():
    from app.services.linux_pe import run_linux_pe_cron
    result = await run_linux_pe_cron()
    return {"result": result}


@router.post("/linux-pe/full")
async def linux_pe_full(req: LinuxPEScanRequest):
    from app.services.linux_pe import run_linux_pe_full
    result = await run_linux_pe_full(req.target_ip)
    return {"result": result}
