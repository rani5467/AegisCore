from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class PivotSetupRequest(BaseModel):
    tool: str
    jump_host: str
    target_net: str = ""
    local_port: int = 1080
    username: str = "root"

class PivotStrategyRequest(BaseModel):
    scenario: str


@router.get("/pivoting/tools")
async def list_pivot_tools():
    from app.services.pivoting import list_pivot_tools
    return {"tools": list_pivot_tools()}


@router.post("/pivoting/setup")
async def setup_pivot(req: PivotSetupRequest):
    from app.services.pivoting import run_pivot_setup
    result = await run_pivot_setup(req.tool, req.jump_host, req.target_net, req.local_port, req.username)
    return {"result": result}


@router.post("/pivoting/strategy")
async def pivot_strategy(req: PivotStrategyRequest):
    from app.services.pivoting import run_pivot_strategy
    result = await run_pivot_strategy(req.scenario)
    return {"result": result}
