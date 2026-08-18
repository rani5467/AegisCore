from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class ADEnumRequest(BaseModel):
    domain: str
    dc_ip: str
    username: str = ""
    password: str = ""

class ADAttackRequest(BaseModel):
    domain: str
    dc_ip: str
    vector: str
    username: str = ""
    password: str = ""

class BloodHoundRequest(BaseModel):
    domain: str
    dc_ip: str
    username: str
    password: str


@router.post("/ad/enum")
async def ad_enum(req: ADEnumRequest):
    from app.services.ad_security import run_ad_enum
    result = await run_ad_enum(req.domain, req.dc_ip, req.username, req.password)
    return {"result": result}


@router.post("/ad/attack")
async def ad_attack(req: ADAttackRequest):
    from app.services.ad_security import run_ad_attack
    result = await run_ad_attack(req.domain, req.dc_ip, req.vector, req.username, req.password)
    return {"result": result}


@router.get("/ad/vectors")
async def ad_vectors():
    from app.services.ad_security import list_ad_vectors
    from app.services.ad_security import AD_ATTACK_VECTORS
    return {"vectors": AD_ATTACK_VECTORS}


@router.post("/ad/bloodhound")
async def ad_bloodhound(req: BloodHoundRequest):
    from app.services.ad_security import run_bloodhound_enum
    result = await run_bloodhound_enum(req.domain, req.dc_ip, req.username, req.password)
    return {"result": result}
