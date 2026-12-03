from typing import List, Optional
import datetime
import hashlib
import logging
import time
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.api.ws import broadcast
from app.core.tenant_context import (
    TenantContext,
    get_tenant_context,
    get_current_tenant_context,
)
from app.core.rbac import (
    Permission,
    ROLE_PERMISSIONS_WS,
    check_permission,
    verify_resource_ownership,
    log_rbac_denial,
)
from app.core.ws_manager import EventScope

logger = logging.getLogger("aegiscore.soc")

router = APIRouter(prefix="/soc", tags=["soc-enterprise"])

# ── Pydantic Schemas ──

class CreateIncidentRequest(BaseModel):
    title: str
    description: str
    severity: str = "medium"
    related_alert_ids: List[str] = []
    alertIds: Optional[List[str]] = None
    workspace_id: Optional[str] = None

    def get_related_alert_ids(self) -> List[str]:
        if self.related_alert_ids:
            return self.related_alert_ids
        if self.alertIds:
            return self.alertIds
        return []

class UpdateIncidentStatusRequest(BaseModel):
    status: str

class AssignIncidentRequest(BaseModel):
    assignee: str

class AddNoteRequest(BaseModel):
    author: str
    text: str

class LinkAlertsRequest(BaseModel):
    alert_ids: List[str]

# ── Helpers ──

def _to_utc(dt: Optional[datetime.datetime]) -> Optional[datetime.datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _verify_incident_access_and_get(
    db: Session,
    ctx: TenantContext,
    incident_id: str,
    action: str = "read",  # "read" or "update"
) -> models.Incident:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    if inc.organization_id != ctx.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")

    if ctx.is_workspace_scoped:
        if inc.workspace_id != ctx.workspace_id:
            raise HTTPException(status_code=404, detail="Incident not found")
        target_perm = Permission.INCIDENT_READ if action == "read" else Permission.INCIDENT_UPDATE
        if not check_permission(ctx, target_perm):
            raise HTTPException(
                status_code=403,
                detail=f"PERMISSION_DENIED: User lacks permission '{target_perm.value}'",
            )
    else:
        if inc.workspace_id is None:
            target_perm = Permission.ORG_READ if action == "read" else Permission.ORG_UPDATE
            if not check_permission(ctx, target_perm):
                raise HTTPException(
                    status_code=403,
                    detail=f"PERMISSION_DENIED: User lacks permission '{target_perm.value}'",
                )
        else:
            # Org-scoped context accessing workspace incident
            ws_mem = (
                db.query(models.WorkspaceMembership)
                .filter(
                    models.WorkspaceMembership.user_id == ctx.user_id,
                    models.WorkspaceMembership.workspace_id == inc.workspace_id,
                )
                .first()
            )
            if not ws_mem:
                raise HTTPException(
                    status_code=403,
                    detail="TENANT_SCOPE_REQUIRED: Workspace context required for workspace incident",
                )
            perms = ROLE_PERMISSIONS_WS.get(ws_mem.role, frozenset())
            target_perm_val = (
                Permission.INCIDENT_READ.value if action == "read" else Permission.INCIDENT_UPDATE.value
            )
            if target_perm_val not in perms:
                raise HTTPException(
                    status_code=403,
                    detail=f"PERMISSION_DENIED: User lacks permission '{target_perm_val}'",
                )

    return inc


# ── Incident CRUD ──

@router.get("/incidents")
async def list_incidents(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
):
    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:read'",
            )
        query = db.query(models.Incident).filter(
            models.Incident.organization_id == ctx.organization_id,
            models.Incident.workspace_id == ctx.workspace_id,
        )
    else:
        if not check_permission(ctx, Permission.ORG_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )
        query = db.query(models.Incident).filter(
            models.Incident.organization_id == ctx.organization_id,
            models.Incident.workspace_id.is_(None),
        )

    if status:
        query = query.filter(models.Incident.status == status)
    if severity:
        query = query.filter(models.Incident.severity == severity)

    incidents = query.order_by(models.Incident.created_at.desc()).all()
    return {
        "incidents": [
            {
                "id": i.id,
                "title": i.title,
                "description": i.description,
                "status": i.status,
                "severity": i.severity,
                "assignee": i.assignee,
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "updated_at": i.updated_at.isoformat() if i.updated_at else None,
                "closed_at": i.closed_at.isoformat() if i.closed_at else None,
                "timeline": i.timeline or [],
                "related_alert_ids": i.related_alert_ids or [],
                "notes": i.notes or [],
            }
            for i in incidents
        ],
        "total": len(incidents),
    }


@router.post("/incidents")
async def create_incident(
    req: CreateIncidentRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    effective_org = ctx.organization_id
    effective_ws = None

    if ctx.is_workspace_scoped:
        if req.workspace_id and req.workspace_id != ctx.workspace_id:
            raise HTTPException(
                status_code=400,
                detail="BAD_REQUEST: Target workspace does not match active TenantContext",
            )
        effective_ws = ctx.workspace_id
        if not check_permission(ctx, Permission.INCIDENT_CREATE):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:create'",
            )
    else:
        # Organization-scoped context
        if req.workspace_id:
            ws = (
                db.query(models.Workspace)
                .filter(
                    models.Workspace.id == req.workspace_id,
                    models.Workspace.organization_id == effective_org,
                )
                .first()
            )
            if not ws or ws.is_archived:
                raise HTTPException(
                    status_code=403,
                    detail="Unauthorized workspace selection",
                )
            ws_mem = (
                db.query(models.WorkspaceMembership)
                .filter(
                    models.WorkspaceMembership.user_id == ctx.user_id,
                    models.WorkspaceMembership.workspace_id == req.workspace_id,
                )
                .first()
            )
            if not ws_mem and ctx.organization_role not in ("owner", "admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Unauthorized workspace selection",
                )
            ws_role = ws_mem.role if ws_mem else "lead"
            perms = ROLE_PERMISSIONS_WS.get(ws_role, frozenset())
            if Permission.INCIDENT_CREATE.value not in perms:
                raise HTTPException(
                    status_code=403,
                    detail="PERMISSION_DENIED: User lacks permission 'incident:create'",
                )
            effective_ws = req.workspace_id
        else:
            # Org-level incident (workspace_id is None)
            if not check_permission(ctx, Permission.ORG_UPDATE):
                raise HTTPException(
                    status_code=403,
                    detail="PERMISSION_DENIED: User lacks permission 'org:update'",
                )
            effective_ws = None

    rel_ids = req.get_related_alert_ids()
    if rel_ids:
        if effective_ws is None:
            raise HTTPException(
                status_code=400,
                detail="Cannot link workspace alerts to organization-level incident",
            )
        alerts = (
            db.query(models.Alert)
            .filter(models.Alert.id.in_(rel_ids), models.Alert.workspace_id == effective_ws)
            .all()
        )
        if len(alerts) != len(rel_ids):
            raise HTTPException(
                status_code=404,
                detail="One or more related alerts not found in workspace",
            )

    inc_id = hashlib.md5(f"{req.title}{time.time()}".encode()).hexdigest()[:12]
    now = datetime.datetime.now(datetime.timezone.utc)
    timeline = [{"action": "created", "by": ctx.username, "timestamp": now.isoformat()}]

    incident = models.Incident(
        id=inc_id,
        organization_id=effective_org,
        workspace_id=effective_ws,
        title=req.title,
        description=req.description,
        severity=req.severity,
        assignee=ctx.username,
        created_at=now,
        updated_at=now,
        timeline=timeline,
        related_alert_ids=rel_ids,
        notes=[],
    )
    db.add(incident)
    if rel_ids:
        db.query(models.Alert).filter(models.Alert.id.in_(rel_ids)).update(
            {"status": "investigating", "updated_at": now}, synchronize_session=False
        )
    db.commit()

    if incident.workspace_id:
        await broadcast(
            "incident_update",
            {"type": "created", "incident_id": inc_id},
            scope=EventScope(
                organization_id=incident.organization_id,
                workspace_id=incident.workspace_id,
                target_audience="workspace",
            ),
        )
    else:
        logger.warning(
            "SECURITY: Suppressing incident_update broadcast for incident '%s': "
            "workspace_id is None and no approved Organization-level incident read permission exists.",
            inc_id,
        )

    return {
        "id": inc_id,
        "title": req.title,
        "description": req.description,
        "status": "open",
        "severity": req.severity,
        "assignee": ctx.username,
        "timeline": timeline,
        "related_alert_ids": rel_ids,
        "notes": [],
    }


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: str,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    inc = _verify_incident_access_and_get(db, ctx, incident_id, action="read")
    return {
        "id": inc.id,
        "title": inc.title,
        "description": inc.description,
        "status": inc.status,
        "severity": inc.severity,
        "assignee": inc.assignee,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "closed_at": inc.closed_at.isoformat() if inc.closed_at else None,
        "timeline": inc.timeline or [],
        "related_alert_ids": inc.related_alert_ids or [],
        "notes": inc.notes or [],
    }


@router.put("/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: str,
    req: UpdateIncidentStatusRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    inc = _verify_incident_access_and_get(db, ctx, incident_id, action="update")
    now = datetime.datetime.now(datetime.timezone.utc)
    old_status = inc.status
    inc.status = req.status
    inc.updated_at = now
    if req.status == "closed":
        inc.closed_at = now
    timeline_entry = {
        "action": f"status_change: {old_status} -> {req.status}",
        "by": ctx.username,
        "timestamp": now.isoformat(),
    }
    inc.timeline = (inc.timeline or []) + [timeline_entry]
    db.commit()

    if inc.workspace_id:
        await broadcast(
            "incident_update",
            {"type": "status_change", "incident_id": incident_id, "new_status": req.status},
            scope=EventScope(
                organization_id=inc.organization_id,
                workspace_id=inc.workspace_id,
                target_audience="workspace",
            ),
        )
    else:
        logger.warning(
            "SECURITY: Suppressing incident_update broadcast for incident '%s': "
            "workspace_id is None and no approved Organization-level incident read permission exists.",
            incident_id,
        )
    return {"status": "ok", "incident_id": incident_id, "new_status": req.status}


@router.put("/incidents/{incident_id}/assign")
async def assign_incident(
    incident_id: str,
    req: AssignIncidentRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    inc = _verify_incident_access_and_get(db, ctx, incident_id, action="update")
    now = datetime.datetime.now(datetime.timezone.utc)
    old_assignee = inc.assignee
    inc.assignee = req.assignee
    inc.updated_at = now
    timeline_entry = {
        "action": f"assigned: {old_assignee or 'unassigned'} -> {req.assignee}",
        "by": ctx.username,
        "timestamp": now.isoformat(),
    }
    inc.timeline = (inc.timeline or []) + [timeline_entry]
    db.commit()
    return {"status": "ok", "incident_id": incident_id, "assignee": req.assignee}


@router.post("/incidents/{incident_id}/notes")
async def add_incident_note(
    incident_id: str,
    req: AddNoteRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    inc = _verify_incident_access_and_get(db, ctx, incident_id, action="update")
    now = datetime.datetime.now(datetime.timezone.utc)
    author = req.author or ctx.username
    note = {"author": author, "text": req.text, "timestamp": now.isoformat()}
    inc.notes = (inc.notes or []) + [note]
    inc.updated_at = now
    inc.timeline = (inc.timeline or []) + [
        {"action": "note_added", "by": author, "timestamp": now.isoformat()}
    ]
    db.commit()
    return {"status": "ok", "note": note}


@router.post("/incidents/{incident_id}/link-alerts")
async def link_alerts_to_incident(
    incident_id: str,
    req: LinkAlertsRequest,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    inc = _verify_incident_access_and_get(db, ctx, incident_id, action="update")
    if inc.workspace_id is None:
        raise HTTPException(
            status_code=400,
            detail="Cannot link alerts to organization-level incident",
        )

    now = datetime.datetime.now(datetime.timezone.utc)
    existing = set(inc.related_alert_ids or [])
    new_ids = [aid for aid in req.alert_ids if aid not in existing]

    if new_ids:
        alerts = (
            db.query(models.Alert)
            .filter(models.Alert.id.in_(new_ids), models.Alert.workspace_id == inc.workspace_id)
            .all()
        )
        if len(alerts) != len(new_ids):
            raise HTTPException(
                status_code=404,
                detail="One or more alerts not found in workspace",
            )
        inc.related_alert_ids = (inc.related_alert_ids or []) + new_ids
        inc.updated_at = now
        inc.timeline = (inc.timeline or []) + [
            {"action": f"linked {len(new_ids)} alert(s)", "by": ctx.username, "timestamp": now.isoformat()}
        ]
        db.query(models.Alert).filter(models.Alert.id.in_(new_ids)).update(
            {"status": "investigating", "updated_at": now}, synchronize_session=False
        )
        db.commit()

    return {"status": "ok", "linked": new_ids}


# ── Dashboard & Metrics ──

@router.get("/dashboard")
async def get_soc_dashboard(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    now = datetime.datetime.now(datetime.timezone.utc)
    day_ago = now - datetime.timedelta(days=1)
    week_ago = now - datetime.timedelta(days=7)

    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:read'",
            )
        alerts = db.query(models.Alert).filter(models.Alert.workspace_id == ctx.workspace_id).all()
        incidents = (
            db.query(models.Incident)
            .filter(
                models.Incident.organization_id == ctx.organization_id,
                models.Incident.workspace_id == ctx.workspace_id,
            )
            .all()
        )
    else:
        if not check_permission(ctx, Permission.ORG_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )
        alerts = (
            db.query(models.Alert)
            .join(models.Workspace, models.Alert.workspace_id == models.Workspace.id)
            .filter(models.Workspace.organization_id == ctx.organization_id)
            .all()
        )
        incidents = (
            db.query(models.Incident)
            .filter(models.Incident.organization_id == ctx.organization_id)
            .all()
        )

    # Alert volume time-series (last 24h by hour)
    recent_alerts = [a for a in alerts if a.timestamp and _to_utc(a.timestamp) >= day_ago]
    hourly_volume = {}
    for a in recent_alerts:
        ts = _to_utc(a.timestamp)
        hour_key = ts.strftime("%Y-%m-%d %H:00")
        hourly_volume[hour_key] = hourly_volume.get(hour_key, 0) + 1
    volume_timeseries = sorted(
        [{"time": k, "count": v} for k, v in hourly_volume.items()], key=lambda x: x["time"]
    )

    # Alert volume by day for last 7 days
    weekly_alerts = [a for a in alerts if a.timestamp and _to_utc(a.timestamp) >= week_ago]
    daily_volume = {}
    for a in weekly_alerts:
        ts = _to_utc(a.timestamp)
        day_key = ts.strftime("%Y-%m-%d")
        daily_volume[day_key] = daily_volume.get(day_key, 0) + 1
    daily_timeseries = sorted(
        [{"date": k, "count": v} for k, v in daily_volume.items()], key=lambda x: x["date"]
    )

    # Top alert types
    type_counts = {}
    for a in alerts:
        t = a.type or "unknown"
        type_counts[t] = type_counts.get(t, 0) + 1
    top_types = sorted(
        [{"type": k, "count": v} for k, v in type_counts.items()], key=lambda x: -x["count"]
    )[:5]

    # Top source IPs
    ip_counts = {}
    for a in alerts:
        ip = a.source_ip or "unknown"
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    top_ips = sorted(
        [{"ip": k, "count": v} for k, v in ip_counts.items()], key=lambda x: -x["count"]
    )[:5]

    # Status counts
    status_counts = {}
    for a in alerts:
        s = a.status or "new"
        status_counts[s] = status_counts.get(s, 0) + 1

    # Severity distribution
    severity_counts = {}
    for a in alerts:
        s = a.severity or "info"
        severity_counts[s] = severity_counts.get(s, 0) + 1

    # Incident counts by status
    incident_status = {}
    for i in incidents:
        s = i.status or "open"
        incident_status[s] = incident_status.get(s, 0) + 1

    return {
        "alert_volume_24h": volume_timeseries,
        "alert_volume_7d": daily_timeseries,
        "top_alert_types": top_types,
        "top_source_ips": top_ips,
        "status_distribution": status_counts,
        "severity_distribution": severity_counts,
        "incident_status": incident_status,
        "total_alerts": len(alerts),
        "total_incidents": len(incidents),
        "open_alerts": status_counts.get("new", 0),
        "investigating_alerts": status_counts.get("investigating", 0),
    }


@router.get("/metrics")
async def get_soc_metrics(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    now = datetime.datetime.now(datetime.timezone.utc)

    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:read'",
            )
        alerts = db.query(models.Alert).filter(models.Alert.workspace_id == ctx.workspace_id).all()
        incidents = (
            db.query(models.Incident)
            .filter(
                models.Incident.organization_id == ctx.organization_id,
                models.Incident.workspace_id == ctx.workspace_id,
            )
            .all()
        )
    else:
        if not check_permission(ctx, Permission.ORG_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )
        alerts = (
            db.query(models.Alert)
            .join(models.Workspace, models.Alert.workspace_id == models.Workspace.id)
            .filter(models.Workspace.organization_id == ctx.organization_id)
            .all()
        )
        incidents = (
            db.query(models.Incident)
            .filter(models.Incident.organization_id == ctx.organization_id)
            .all()
        )

    # MTTR: avg time from created to closed for closed incidents
    closed_incidents = [
        i for i in incidents if i.status == "closed" and i.closed_at and i.created_at
    ]
    mttr = None
    if closed_incidents:
        total_seconds = sum(
            (_to_utc(i.closed_at) - _to_utc(i.created_at)).total_seconds() for i in closed_incidents
        )
        mttr = round(total_seconds / len(closed_incidents))

    # MTTD: avg time from created to first acknowledgment (status change)
    acknowledged = [
        a for a in alerts if a.status != "new" and a.updated_at and a.timestamp
    ]
    mttd = None
    if acknowledged:
        total_seconds = sum(
            (_to_utc(a.updated_at) - _to_utc(a.timestamp)).total_seconds() for a in acknowledged
        )
        mttd = round(total_seconds / len(acknowledged))

    # SLA breach: alerts still "new" after 24h
    sla_breach = sum(
        1
        for a in alerts
        if a.status == "new"
        and a.timestamp
        and (now - _to_utc(a.timestamp)).total_seconds() > 86400
    )

    # Alert volume last 30 days by day
    thirty_days_ago = now - datetime.timedelta(days=30)
    thirty_day_alerts = [
        a for a in alerts if a.timestamp and _to_utc(a.timestamp) >= thirty_days_ago
    ]
    daily_volume = {}
    for a in thirty_day_alerts:
        ts = _to_utc(a.timestamp)
        day_key = ts.strftime("%Y-%m-%d")
        daily_volume[day_key] = daily_volume.get(day_key, 0) + 1
    volume_30d = sorted(
        [{"date": k, "count": v} for k, v in daily_volume.items()], key=lambda x: x["date"]
    )

    # Per-analyst stats
    analyst_counts = {}
    for a in alerts:
        assignee = a.assignee or "unassigned"
        if assignee not in analyst_counts:
            analyst_counts[assignee] = {"assigned": 0, "resolved": 0}
        analyst_counts[assignee]["assigned"] += 1
        if a.status in ("resolved", "dismissed"):
            analyst_counts[assignee]["resolved"] += 1
    analyst_stats = [
        {"analyst": k, "assigned": v["assigned"], "resolved": v["resolved"]}
        for k, v in analyst_counts.items()
    ]

    return {
        "mttr_seconds": mttr,
        "mttd_seconds": mttd,
        "mttr_display": str(datetime.timedelta(seconds=mttr)) if mttr else None,
        "mttd_display": str(datetime.timedelta(seconds=mttd)) if mttd else None,
        "sla_breach_count": sla_breach,
        "alert_volume_30d": volume_30d,
        "analyst_stats": analyst_stats,
        "total_closed_incidents": len(closed_incidents),
    }


@router.get("/telemetry/risk-history")
async def get_risk_history(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Calculate moving risk metrics over the last 12 hours based on real alerts,
    scans, and firewall actions scoped strictly to the active tenant context."""
    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.INCIDENT_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'incident:read'",
            )
        alerts_q = db.query(models.Alert).filter(models.Alert.workspace_id == ctx.workspace_id)
        scans_q = db.query(models.ScanResult).filter(models.ScanResult.workspace_id == ctx.workspace_id)
    else:
        if not check_permission(ctx, Permission.ORG_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )
        alerts_q = db.query(models.Alert).join(
            models.Workspace, models.Alert.workspace_id == models.Workspace.id
        ).filter(models.Workspace.organization_id == ctx.organization_id)
        scans_q = db.query(models.ScanResult).join(
            models.Workspace, models.ScanResult.workspace_id == models.Workspace.id
        ).filter(models.Workspace.organization_id == ctx.organization_id)

    now = datetime.datetime.now(datetime.timezone.utc)
    points = []

    active_threats = alerts_q.filter(models.Alert.status == "new").count()
    investigating = alerts_q.filter(models.Alert.status == "investigating").count()
    base_risk = min(85, max(8, (active_threats * 15) + (investigating * 5)))

    for i in range(11, -1, -1):
        window_start = now - datetime.timedelta(hours=i + 1)
        window_end = now - datetime.timedelta(hours=i)

        hour_alerts = alerts_q.filter(
            models.Alert.timestamp >= window_start,
            models.Alert.timestamp < window_end,
        ).count()
        hour_scans = scans_q.filter(
            models.ScanResult.timestamp >= window_start,
            models.ScanResult.timestamp < window_end,
        ).count()

        hour_label = window_end.strftime("%H:%M")
        # Moving factor with dynamic variance
        hour_risk = min(100, max(5, base_risk + (hour_alerts * 10) + (hour_scans * 3)))
        points.append({"t": hour_label, "risk": hour_risk})

    return {"risk_history": points, "current_risk": points[-1]["risk"] if points else base_risk}
