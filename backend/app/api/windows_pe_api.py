from fastapi import APIRouter, Depends
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])


@router.post("/windows-pe/services")
async def windows_pe_services():
    from app.services.windows_pe import run_windows_pe_services
    result = await run_windows_pe_services()
    return {"result": result}


@router.post("/windows-pe/registry")
async def windows_pe_registry():
    from app.services.windows_pe import run_windows_pe_registry
    result = await run_windows_pe_registry()
    return {"result": result}


@router.post("/windows-pe/tokens")
async def windows_pe_tokens():
    from app.services.windows_pe import run_windows_pe_tokens
    result = await run_windows_pe_tokens()
    return {"result": result}


@router.get("/windows-pe/checklist")
async def windows_pe_checklist():
    from app.services.windows_pe import run_windows_privesc_checklist
    result = await run_windows_privesc_checklist()
    return {"result": result}
