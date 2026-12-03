from typing import List, Dict, Optional
import os
import datetime
import logging
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.core.rbac import (
    Permission,
    require_org_permission,
    check_permission,
    verify_resource_ownership,
    ROLE_PERMISSIONS_WS,
)
from app.core.tenant_context import TenantContext, get_tenant_context
from app.api.ws import broadcast
from app.core.ws_manager import EventScope

logger = logging.getLogger("aegiscore.soc")

router = APIRouter(prefix="/soc", tags=["soc"])

class RuleRequest(BaseModel):
    condition: str
    action: str
    priority: str = "medium"

class StatusUpdateRequest(BaseModel):
    status: str

class AssignRequest(BaseModel):
    assignee: str

class BulkStatusRequest(BaseModel):
    ids: List[str]
    status: str


def _verify_alert_access_and_get(
    db: Session,
    ctx: TenantContext,
    alert_id: str,
    action: str = "read",  # "read" or "update"
) -> tuple[models.Alert, str]:
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    ws = db.query(models.Workspace).filter(models.Workspace.id == alert.workspace_id).first()
    if not ws:
        raise HTTPException(status_code=404, detail="Alert not found")
    org_id = ws.organization_id

    if org_id != ctx.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")

    if ctx.is_workspace_scoped:
        if alert.workspace_id != ctx.workspace_id:
            raise HTTPException(status_code=404, detail="Alert not found")
        target_perm = Permission.INCIDENT_READ if action == "read" else Permission.INCIDENT_UPDATE
        if not check_permission(ctx, target_perm):
            raise HTTPException(
                status_code=403,
                detail=f"PERMISSION_DENIED: User lacks permission '{target_perm.value}'",
            )
    else:
        target_perm = Permission.ORG_READ if action == "read" else Permission.ORG_UPDATE
        if not check_permission(ctx, target_perm):
            raise HTTPException(
                status_code=403,
                detail=f"PERMISSION_DENIED: User lacks permission '{target_perm.value}'",
            )

    return alert, org_id


@router.get("/alerts")
async def get_alerts(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    type: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: Optional[str] = Query("newest"),
):
    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:read'",
            )
        query = db.query(models.Alert).filter(models.Alert.workspace_id == ctx.workspace_id)
    else:
        if not check_permission(ctx, Permission.ORG_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )
        query = (
            db.query(models.Alert)
            .join(models.Workspace, models.Alert.workspace_id == models.Workspace.id)
            .filter(models.Workspace.organization_id == ctx.organization_id)
        )

    if status:
        query = query.filter(models.Alert.status == status)
    if severity:
        query = query.filter(models.Alert.severity == severity)
    if type:
        query = query.filter(models.Alert.type == type)
    if q:
        query = query.filter(models.Alert.description.ilike(f"%{q}%"))
    if sort == "oldest":
        query = query.order_by(models.Alert.timestamp.asc())
    else:
        query = query.order_by(models.Alert.timestamp.desc())

    db_alerts = query.all()
    return {
        "alerts": [
            {
                "id": a.id,
                "severity": a.severity,
                "type": a.type,
                "source_ip": a.source_ip,
                "description": a.description,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "status": a.status,
                "assignee": a.assignee,
                "updated_at": a.updated_at.isoformat() if a.updated_at else None,
            }
            for a in db_alerts
        ],
        "total": len(db_alerts),
    }


@router.put("/alerts/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    req: StatusUpdateRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    alert, org_id = _verify_alert_access_and_get(db, ctx, alert_id, action="update")
    now = datetime.datetime.now(datetime.timezone.utc)
    alert.status = req.status
    alert.updated_at = now
    db.commit()

    await broadcast(
        "alert_update",
        {"type": "status_change", "alert_id": alert_id, "new_status": req.status},
        scope=EventScope(
            organization_id=org_id,
            workspace_id=alert.workspace_id,
            target_audience="workspace",
        ),
    )
    return {"status": "ok", "alert_id": alert_id, "new_status": req.status}


@router.put("/alerts/{alert_id}/assign")
async def assign_alert(
    alert_id: str,
    req: AssignRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    alert, org_id = _verify_alert_access_and_get(db, ctx, alert_id, action="update")

    target_assignee = req.assignee.strip() if req.assignee else None
    if target_assignee:
        user_obj = db.query(models.User).filter(models.User.username == target_assignee).first()
        if not user_obj:
            raise HTTPException(status_code=404, detail=f"Assignee '{target_assignee}' not found")
        ws_mem = (
            db.query(models.WorkspaceMembership)
            .filter(
                models.WorkspaceMembership.user_id == user_obj.id,
                models.WorkspaceMembership.workspace_id == alert.workspace_id,
            )
            .first()
        )
        if not ws_mem:
            raise HTTPException(
                status_code=400,
                detail=f"Assignee '{target_assignee}' is not an authorized member of workspace '{alert.workspace_id}'",
            )

    now = datetime.datetime.now(datetime.timezone.utc)
    alert.assignee = target_assignee
    alert.updated_at = now
    db.commit()

    await broadcast(
        "alert_update",
        {"type": "assigned", "alert_id": alert_id, "assignee": target_assignee},
        scope=EventScope(
            organization_id=org_id,
            workspace_id=alert.workspace_id,
            target_audience="workspace",
        ),
    )
    return {"status": "ok", "alert_id": alert_id, "assignee": target_assignee}


@router.post("/alerts/bulk")
async def bulk_update_alerts(
    req: BulkStatusRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    if not req.ids:
        return {"status": "ok", "updated": 0}

    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_UPDATE):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:update'",
            )
    else:
        if not check_permission(ctx, Permission.ORG_UPDATE):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:update'",
            )

    unique_ids = list(set(req.ids))
    alerts = db.query(models.Alert).filter(models.Alert.id.in_(unique_ids)).all()
    if len(alerts) != len(unique_ids):
        raise HTTPException(
            status_code=404,
            detail="One or more alerts not found or access denied",
        )

    # Fail closed: reject the entire batch if ANY alert belongs outside caller's tenant
    if ctx.is_workspace_scoped:
        for a in alerts:
            if a.workspace_id != ctx.workspace_id:
                raise HTTPException(
                    status_code=404,
                    detail="One or more alerts not found or access denied",
                )
    else:
        ws_ids = {a.workspace_id for a in alerts}
        valid_ws_count = (
            db.query(models.Workspace.id)
            .filter(
                models.Workspace.id.in_(ws_ids),
                models.Workspace.organization_id == ctx.organization_id,
            )
            .count()
        )
        if valid_ws_count != len(ws_ids):
            raise HTTPException(
                status_code=404,
                detail="One or more alerts not found or access denied",
            )

    now = datetime.datetime.now(datetime.timezone.utc)
    for a in alerts:
        a.status = req.status
        a.updated_at = now
    db.commit()

    return {"status": "ok", "updated": len(alerts)}

@router.post("/rules")
async def add_rule(
    req: RuleRequest,
    ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_RULE_CREATE)),
    db: Session = Depends(session.get_db),
):
    import hashlib, time
    rule_id = hashlib.md5(f"{req.condition}{time.time()}".encode()).hexdigest()[:8]
    rule = models.AutomationRule(
        id=rule_id,
        organization_id=ctx.organization_id,
        condition=req.condition,
        action=req.action,
        priority=req.priority,
        created_by=ctx.username,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule

@router.get("/rules")
async def get_rules(
    ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_RULE_READ)),
    db: Session = Depends(session.get_db),
):
    rules = (
        db.query(models.AutomationRule)
        .filter(models.AutomationRule.organization_id == ctx.organization_id)
        .all()
    )
    return {"rules": rules}

@router.delete("/rules/{rule_id}")
async def delete_rule(
    rule_id: str,
    ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_RULE_DELETE)),
    db: Session = Depends(session.get_db),
):
    rule = (
        db.query(models.AutomationRule)
        .filter(
            models.AutomationRule.id == rule_id,
            models.AutomationRule.organization_id == ctx.organization_id,
        )
        .first()
    )
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found or permission denied")
    verify_resource_ownership(rule, ctx)
    db.delete(rule)
    db.commit()
    return {"status": "ok", "deleted": rule_id}

@router.get("/audit")
async def get_audit_log(
    ctx: TenantContext = Depends(require_org_permission(Permission.ORG_AUDIT_READ)),
    db: Session = Depends(session.get_db),
    limit: Optional[int] = Query(100, ge=1, le=100),
):
    """View audit log. Organization Owners and Admins see all organization actions; Analysts see only their own actions."""
    ctx.validate()

    # Defense-in-depth: Reject workspace-scoped context explicitly
    if ctx.is_workspace_scoped:
        raise HTTPException(
            status_code=403,
            detail="TENANT_SCOPE_REQUIRED: Workspace-scoped audit access is not supported in Phase 3B.2.2; active organization-only context required",
        )

    # Primary SQL isolation: Filter strictly by verified organization_id
    query = db.query(models.AuditLog).filter(models.AuditLog.organization_id == ctx.organization_id)

    # Scoped role visibility: Analysts see only their own actions
    if ctx.organization_role not in ("owner", "admin"):
        query = query.filter(models.AuditLog.username == ctx.username)

    effective_limit = min(max(1, limit or 100), 100)
    query = query.order_by(models.AuditLog.timestamp.desc(), models.AuditLog.id.desc()).limit(effective_limit)
    db_logs = query.all()

    # Defense-in-depth resource ownership check
    for a in db_logs:
        verify_resource_ownership(a, ctx)

    return {
        "audit": [
            {
                "id": a.id,
                "username": a.username,
                "action": a.action,
                "target": a.target,
                "command": a.command,
                "status": a.status,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            }
            for a in db_logs
        ]
    }

@router.get("/evidence")
async def get_evidence(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Retrieve operational technical evidence scoped strictly to active tenant context.
    
    Fails closed against unpartitioned shared filesystem logs to prevent cross-tenant disclosure.
    """
    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:read'",
            )
        scans = (
            db.query(models.ScanResult)
            .filter(models.ScanResult.workspace_id == ctx.workspace_id)
            .order_by(models.ScanResult.timestamp.desc())
            .limit(5)
            .all()
        )
    else:
        if not check_permission(ctx, Permission.ORG_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )
        scans = (
            db.query(models.ScanResult)
            .join(models.Workspace, models.ScanResult.workspace_id == models.Workspace.id)
            .filter(models.Workspace.organization_id == ctx.organization_id)
            .order_by(models.ScanResult.timestamp.desc())
            .limit(5)
            .all()
        )

    evidence_list = []
    for s in scans:
        ports_str = f"ports: {s.ports}" if s.ports else "no open ports"
        evidence_list.append(f"[Scan] {s.target} - tool: {s.type or 'scanner'}, {ports_str}")

    return evidence_list
