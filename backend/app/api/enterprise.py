from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session
from app.core.rbac import (
    Permission,
    require_permission,
    check_permission,
    log_rbac_denial,
)
from app.core.tenant_context import TenantContext, get_tenant_context
from app.db.session import get_db
from app.nexus.enterprise.gate import approval_store, ssh_store, sudo_store

router = APIRouter(prefix="/enterprise")


def require_privileged_credential_access(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Optional[Session] = Depends(get_db),
) -> TenantContext:
    ctx.validate()
    if not ctx.is_workspace_scoped or not ctx.workspace_id:
        raise HTTPException(
            status_code=403,
            detail="TENANT_SCOPE_REQUIRED: Active workspace context required",
        )
    has_terminal = check_permission(ctx, Permission.EXECGATE_TERMINAL.value)
    has_tier3 = check_permission(ctx, Permission.EXECGATE_TIER3_RUN.value)
    if not (has_terminal or has_tier3):
        log_rbac_denial(db=db, ctx=ctx, permission=Permission.EXECGATE_TERMINAL.value)
        raise HTTPException(
            status_code=403,
            detail="PERMISSION_DENIED: User lacks privileged execution permissions ('execgate:terminal' or 'execgate:tier3:run')",
        )
    return ctx


class ApprovalResponse(BaseModel):
    request_id: str
    mission_id: Optional[str] = None


@router.post("/approve")
async def approve_command(
    resp: ApprovalResponse,
    ctx: TenantContext = Depends(require_permission(Permission.NEXUS_HITL_APPROVE)),
):
    success, err_code, status_code, *rest = await approval_store.try_consume_approval(
        request_id=resp.request_id,
        approver_ctx=ctx,
        granted=True,
        mission_id=resp.mission_id,
    )
    if not success:
        raise HTTPException(
            status_code=status_code or 403,
            detail=f"Approval request '{resp.request_id}' rejected: {err_code}",
        )
    approval_token = rest[0] if rest else None
    out = {"status": "Command approved"}
    if approval_token:
        out["approval_token"] = approval_token
    return out


@router.post("/reject")
async def reject_command(
    resp: ApprovalResponse,
    ctx: TenantContext = Depends(require_permission(Permission.NEXUS_HITL_APPROVE)),
):
    success, err_code, status_code, *rest = await approval_store.try_consume_approval(
        request_id=resp.request_id,
        approver_ctx=ctx,
        granted=False,
        mission_id=resp.mission_id,
    )
    if not success:
        raise HTTPException(
            status_code=status_code or 403,
            detail=f"Approval request '{resp.request_id}' rejected: {err_code}",
        )
    return {"status": "Command rejected"}


class SudoPasswordSubmit(BaseModel):
    request_id: str
    password: str
    mission_id: Optional[str] = None


@router.post("/sudo_password")
async def submit_sudo_password(
    data: SudoPasswordSubmit,
    ctx: TenantContext = Depends(require_privileged_credential_access),
):
    success, err_code, status_code = await sudo_store.try_consume_sudo(
        request_id=data.request_id,
        password=data.password,
        approver_ctx=ctx,
        mission_id=data.mission_id,
    )
    if not success:
        raise HTTPException(
            status_code=status_code or 403,
            detail=f"Sudo credential request '{data.request_id}' rejected: {err_code}",
        )
    return {"status": "Password received"}


class SSHCredentialsSubmit(BaseModel):
    request_id: str
    password: str
    mission_id: Optional[str] = None


@router.post("/ssh_credentials")
async def submit_ssh_credentials(
    data: SSHCredentialsSubmit,
    ctx: TenantContext = Depends(require_privileged_credential_access),
):
    """Submit SSH password for a remote host with tenant and permission validation."""
    success, err_code, status_code = await ssh_store.try_consume_ssh(
        request_id=data.request_id,
        password=data.password,
        approver_ctx=ctx,
        mission_id=data.mission_id,
    )
    if not success:
        raise HTTPException(
            status_code=status_code or 403,
            detail=f"SSH credential request '{data.request_id}' rejected: {err_code}",
        )
    return {"status": "SSH credentials received"}
