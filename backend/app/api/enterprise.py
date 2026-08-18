from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from app.api.auth import get_current_user
from app.db import models
from app.nexus.enterprise.gate import approval_store, ssh_store

router = APIRouter(prefix="/enterprise")

class ApprovalResponse(BaseModel):
    request_id: str

@router.post("/approve")
async def approve_command(resp: ApprovalResponse, user: models.User = Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    approval_store.approve(resp.request_id, True)
    return {"status": "Command approved"}

@router.post("/reject")
async def reject_command(resp: ApprovalResponse, user: models.User = Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    approval_store.approve(resp.request_id, False)
    return {"status": "Command rejected"}

class SudoPasswordSubmit(BaseModel):
    request_id: str
    password: str

@router.post("/sudo_password")
async def submit_sudo_password(data: SudoPasswordSubmit, user: models.User = Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    from app.nexus.enterprise.gate import sudo_store
    sudo_store.set_password(data.request_id, data.password, user=user.username)
    return {"status": "Password received"}

class SSHCredentialsSubmit(BaseModel):
    request_id: str
    password: str

@router.post("/ssh_credentials")
async def submit_ssh_credentials(data: SSHCredentialsSubmit, user: models.User = Depends(get_current_user)):
    """Submit SSH password for a remote host."""
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    ssh_store.set_credentials(data.request_id, data.password, user=user.username)
    return {"status": "SSH credentials received"}
