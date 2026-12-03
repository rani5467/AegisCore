"""Tenant-isolated NEXUS mission retrieval API."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import (
    Permission,
    check_permission,
    log_rbac_denial,
    require_org_permission,
    verify_resource_ownership,
)
from app.core.tenant_context import TenantContext, get_tenant_context
from app.db import models, session
from app.services import mission_persistence

router = APIRouter()


def _authorize_mission_read(ctx: TenantContext, db: Session) -> None:
    ctx.validate()
    if not ctx.organization_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_SELECTION_REQUIRED: Active organization context required",
        )
    if ctx.is_workspace_scoped:
        if not ctx.workspace_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="TENANT_SELECTION_REQUIRED: Active workspace context required",
            )
        if not check_permission(ctx, Permission.NEXUS_MISSION_READ.value):
            log_rbac_denial(db=db, ctx=ctx, permission=Permission.NEXUS_MISSION_READ.value)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'nexus:mission:read'",
            )
    else:
        if not check_permission(ctx, Permission.ORG_READ.value):
            log_rbac_denial(db=db, ctx=ctx, permission=Permission.ORG_READ.value)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )


@router.get("/missions")
async def list_missions(
    limit: int = 50,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """List persisted missions scoped strictly to the active TenantContext."""
    _authorize_mission_read(ctx, db)
    if ctx.is_workspace_scoped:
        missions = mission_persistence.list_missions(
            username=None,
            limit=limit,
            include_all=True,
            workspace_id=ctx.workspace_id,
        )
    else:
        missions = mission_persistence.list_missions(
            username=None,
            limit=limit,
            include_all=True,
            organization_id=ctx.organization_id,
        )
    return {"missions": missions, "count": len(missions)}


@router.get("/missions/all")
async def list_all_missions(
    limit: int = 50,
    ctx: TenantContext = Depends(require_org_permission(Permission.ORG_READ.value)),
):
    """Organization-scoped mission listing under canonical org:read permission."""
    if ctx.is_workspace_scoped:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TENANT_SCOPE_REQUIRED: Organization-only context required",
        )
    missions = mission_persistence.list_missions(
        username=None,
        limit=limit,
        include_all=True,
        organization_id=ctx.organization_id,
    )
    return {"missions": missions, "count": len(missions)}


@router.get("/missions/{mission_id}")
async def get_mission(
    mission_id: str,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Retrieve a single persisted mission scoped to the validated TenantContext (404 cross-tenant)."""
    _authorize_mission_read(ctx, db)

    if ctx.is_workspace_scoped:
        row = (
            db.query(models.Mission)
            .filter(
                models.Mission.id == mission_id,
                models.Mission.workspace_id == ctx.workspace_id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Mission not found")
        verify_resource_ownership(row, ctx)
    else:
        row = (
            db.query(models.Mission)
            .join(models.Workspace, models.Mission.workspace_id == models.Workspace.id)
            .filter(
                models.Mission.id == mission_id,
                models.Workspace.organization_id == ctx.organization_id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Mission not found")

    out = mission_persistence._row_summary(row)
    out["report"] = row.report or ""
    out["state"] = row.state_json
    return out
