from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from app.nexus.enterprise.gate import approval_store

router = APIRouter()

class ApprovalResponse(BaseModel):
    request_id: str

@router.post("/approve")
async def approve_command(resp: ApprovalResponse):
    approval_store.approve(resp.request_id, True)
    return {"status": "Command approved"}

@router.post("/reject")
async def reject_command(resp: ApprovalResponse):
    approval_store.approve(resp.request_id, False)
    return {"status": "Command rejected"}
