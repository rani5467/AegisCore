from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class APITargetRequest(BaseModel):
    target_url: str


@router.post("/api-security/discover")
async def api_discover(req: APITargetRequest):
    from app.services.api_security import run_api_discovery
    result = await run_api_discovery(req.target_url)
    return {"result": result}


@router.post("/api-security/auth-test")
async def api_auth_test(req: APITargetRequest):
    from app.services.api_security import run_api_auth_test
    result = await run_api_auth_test(req.target_url)
    return {"result": result}


@router.post("/api-security/fuzz")
async def api_fuzz(req: APITargetRequest):
    from app.services.api_security import run_api_fuzz
    result = await run_api_fuzz(req.target_url)
    return {"result": result}


@router.post("/api-security/graphql-scan")
async def api_graphql_scan(req: APITargetRequest):
    from app.services.api_security import run_graphql_scan
    result = await run_graphql_scan(req.target_url)
    return {"result": result}
