from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class ContainerEnumRequest(BaseModel):
    target_context: str = ""


@router.post("/container/enum")
async def container_enum(req: ContainerEnumRequest):
    from app.services.container_security import run_container_enum
    result = await run_container_enum(req.target_context)
    return {"result": result}


@router.post("/container/escape-check")
async def container_escape_check():
    from app.services.container_security import run_docker_escape_check
    result = await run_docker_escape_check()
    return {"result": result}


@router.post("/container/k8s-audit")
async def container_k8s_audit():
    from app.services.container_security import run_k8s_audit
    result = await run_k8s_audit()
    return {"result": result}


@router.get("/container/escape-techniques")
async def container_escape_techniques():
    from app.services.container_security import DOCKER_ESCAPE_TECHNIQUES
    return {"techniques": DOCKER_ESCAPE_TECHNIQUES}


@router.get("/container/tools")
async def container_tools():
    from app.services.container_security import list_container_tools
    import json
    result = json.loads(list_container_tools())
    return {"tools": result}
