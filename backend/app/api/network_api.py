"""Network Discovery & Supervision API Endpoints (admin + workspace + target-whitelist scoped)."""
import logging
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.db import models, session
from app.core.deps import require_admin
from app.core.tenant_context import TenantContext, require_workspace
from app.services.network_daemon import (
    network_daemon,
    parse_authorized_networks,
    _validate_requested_networks,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/network", tags=["Network Supervision"])


class ScanNowRequest(BaseModel):
    targets: Optional[List[str]] = None


def _resolve_network_api_scope(
    ctx: TenantContext,
    db: Session,
    requested_targets: Optional[List[str]] = None,
) -> tuple[str, str, list]:
    ctx.validate()
    if not ctx.organization_id or not str(ctx.organization_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if not ctx.workspace_id or not str(ctx.workspace_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_WORKSPACE_REQUIRED: Active workspace context required",
        )
    org_id = str(ctx.organization_id).strip()
    ws_id = str(ctx.workspace_id).strip()

    ws = (
        db.query(models.Workspace)
        .filter(
            models.Workspace.id == ws_id,
            models.Workspace.organization_id == org_id,
        )
        .first()
    )
    if ws is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Workspace not found in active organization",
        )
    try:
        allowed_nets = parse_authorized_networks(ws.target_whitelist or [])
        _validate_requested_networks(requested_targets, allowed_nets)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))

    return org_id, ws_id, allowed_nets


@router.get("/devices")
async def get_network_devices(
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
) -> Dict[str, Any]:
    """Get discovered network devices strictly within the active workspace's target_whitelist."""
    org_id, ws_id, allowed_nets = _resolve_network_api_scope(ctx, db)
    if not network_daemon.get_devices(
        organization_id=org_id,
        workspace_id=ws_id,
        allowed_targets=allowed_nets,
    ):
        return await network_daemon.run_discovery_cycle(
            organization_id=org_id,
            workspace_id=ws_id,
            allowed_targets=allowed_nets,
        )
    return network_daemon.get_summary(
        organization_id=org_id,
        workspace_id=ws_id,
        allowed_targets=allowed_nets,
    )


@router.post("/scan-now")
async def trigger_network_scan(
    req: Optional[ScanNowRequest] = Body(default=None),
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
) -> Dict[str, Any]:
    """Trigger an immediate network discovery cycle strictly bounded to workspace target_whitelist."""
    requested_targets = req.targets if req else None
    org_id, ws_id, allowed_nets = _resolve_network_api_scope(
        ctx, db, requested_targets=requested_targets
    )
    return await network_daemon.trigger_scan(
        organization_id=org_id,
        workspace_id=ws_id,
        allowed_targets=allowed_nets,
        requested_targets=requested_targets,
    )


@router.get("/status")
async def get_network_daemon_status(
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
) -> Dict[str, Any]:
    """Get status of the network discovery daemon scoped to the active tenant workspace."""
    org_id, ws_id, allowed_nets = _resolve_network_api_scope(ctx, db)
    return network_daemon.get_status(
        organization_id=org_id,
        workspace_id=ws_id,
        allowed_targets=allowed_nets,
    )
