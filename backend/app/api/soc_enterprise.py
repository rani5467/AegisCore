from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.api.ws import broadcast
import datetime
import hashlib
import time

router = APIRouter(prefix="/soc", tags=["soc-enterprise"])

# ── Pydantic Schemas ──

class CreateIncidentRequest(BaseModel):
    title: str
    description: str
    severity: str = "medium"
    related_alert_ids: List[str] = []

class UpdateIncidentStatusRequest(BaseModel):
    status: str

class AssignIncidentRequest(BaseModel):
    assignee: str

class AddNoteRequest(BaseModel):
    author: str
    text: str

class LinkAlertsRequest(BaseModel):
    alert_ids: List[str]

# ── Incident CRUD ──

@router.get("/incidents")
async def list_incidents(
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
):
    query = db.query(models.Incident).order_by(models.Incident.created_at.desc())
    if status:
        query = query.filter(models.Incident.status == status)
    if severity:
        query = query.filter(models.Incident.severity == severity)
    incidents = query.all()
    return {"incidents": [
        {
            "id": i.id, "title": i.title, "description": i.description,
            "status": i.status, "severity": i.severity,
            "assignee": i.assignee,
            "created_at": i.created_at.isoformat(),
            "updated_at": i.updated_at.isoformat(),
            "closed_at": i.closed_at.isoformat() if i.closed_at else None,
            "timeline": i.timeline or [],
            "related_alert_ids": i.related_alert_ids or [],
            "notes": i.notes or [],
        } for i in incidents
    ], "total": len(incidents)}

@router.post("/incidents")
async def create_incident(
    req: CreateIncidentRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    inc_id = hashlib.md5(f"{req.title}{time.time()}".encode()).hexdigest()[:12]
    now = datetime.datetime.now(datetime.timezone.utc)
    timeline = [{"action": "created", "by": user.username, "timestamp": now.isoformat()}]
    incident = models.Incident(
        id=inc_id, title=req.title, description=req.description,
        severity=req.severity, assignee=user.username,
        created_at=now, updated_at=now,
        timeline=timeline, related_alert_ids=req.related_alert_ids,
        notes=[],
    )
    db.add(incident)
    # Update linked alerts status to "investigating"
    if req.related_alert_ids:
        db.query(models.Alert).filter(models.Alert.id.in_(req.related_alert_ids)).update(
            {"status": "investigating", "updated_at": now}, synchronize_session=False
        )
    db.commit()
    await broadcast("incident_update", {"type": "created", "incident_id": inc_id})
    return {
        "id": inc_id, "title": req.title, "description": req.description,
        "status": "open", "severity": req.severity,
        "assignee": user.username, "timeline": timeline,
        "related_alert_ids": req.related_alert_ids, "notes": [],
    }

@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    return {
        "id": inc.id, "title": inc.title, "description": inc.description,
        "status": inc.status, "severity": inc.severity,
        "assignee": inc.assignee,
        "created_at": inc.created_at.isoformat(),
        "updated_at": inc.updated_at.isoformat(),
        "closed_at": inc.closed_at.isoformat() if inc.closed_at else None,
        "timeline": inc.timeline or [],
        "related_alert_ids": inc.related_alert_ids or [],
        "notes": inc.notes or [],
    }

@router.put("/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: str,
    req: UpdateIncidentStatusRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    now = datetime.datetime.now(datetime.timezone.utc)
    old_status = inc.status
    inc.status = req.status
    inc.updated_at = now
    if req.status == "closed":
        inc.closed_at = now
    timeline_entry = {"action": f"status_change: {old_status} -> {req.status}", "by": user.username, "timestamp": now.isoformat()}
    inc.timeline = (inc.timeline or []) + [timeline_entry]
    db.commit()
    await broadcast("incident_update", {"type": "status_change", "incident_id": incident_id, "new_status": req.status})
    return {"status": "ok", "incident_id": incident_id, "new_status": req.status}

@router.put("/incidents/{incident_id}/assign")
async def assign_incident(
    incident_id: str,
    req: AssignIncidentRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    now = datetime.datetime.now(datetime.timezone.utc)
    old_assignee = inc.assignee
    inc.assignee = req.assignee
    inc.updated_at = now
    timeline_entry = {"action": f"assigned: {old_assignee or 'unassigned'} -> {req.assignee}", "by": user.username, "timestamp": now.isoformat()}
    inc.timeline = (inc.timeline or []) + [timeline_entry]
    db.commit()
    return {"status": "ok", "incident_id": incident_id, "assignee": req.assignee}

@router.post("/incidents/{incident_id}/notes")
async def add_incident_note(
    incident_id: str,
    req: AddNoteRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    now = datetime.datetime.now(datetime.timezone.utc)
    note = {"author": req.author, "text": req.text, "timestamp": now.isoformat()}
    inc.notes = (inc.notes or []) + [note]
    inc.updated_at = now
    inc.timeline = (inc.timeline or []) + [{"action": "note_added", "by": req.author, "timestamp": now.isoformat()}]
    db.commit()
    return {"status": "ok", "note": note}

@router.post("/incidents/{incident_id}/link-alerts")
async def link_alerts_to_incident(
    incident_id: str,
    req: LinkAlertsRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    now = datetime.datetime.now(datetime.timezone.utc)
    existing = set(inc.related_alert_ids or [])
    new_ids = [aid for aid in req.alert_ids if aid not in existing]
    inc.related_alert_ids = (inc.related_alert_ids or []) + new_ids
    inc.updated_at = now
    inc.timeline = (inc.timeline or []) + [{"action": f"linked {len(new_ids)} alert(s)", "by": user.username, "timestamp": now.isoformat()}]
    db.query(models.Alert).filter(models.Alert.id.in_(new_ids)).update(
        {"status": "investigating", "updated_at": now}, synchronize_session=False
    )
    db.commit()
    return {"status": "ok", "linked": new_ids}

# ── Dashboard & Metrics ──

@router.get("/dashboard")
async def get_soc_dashboard(
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    now = datetime.datetime.now(datetime.timezone.utc)
    day_ago = now - datetime.timedelta(days=1)
    week_ago = now - datetime.timedelta(days=7)

    alerts = db.query(models.Alert).all()
    incidents = db.query(models.Incident).all()

    # Alert volume time-series (last 24h by hour)
    recent_alerts = [a for a in alerts if a.timestamp and a.timestamp >= day_ago]
    hourly_volume = {}
    for a in recent_alerts:
        hour_key = a.timestamp.strftime("%Y-%m-%d %H:00")
        hourly_volume[hour_key] = hourly_volume.get(hour_key, 0) + 1
    volume_timeseries = sorted([{"time": k, "count": v} for k, v in hourly_volume.items()], key=lambda x: x["time"])

    # Alert volume by day for last 7 days
    weekly_alerts = [a for a in alerts if a.timestamp and a.timestamp >= week_ago]
    daily_volume = {}
    for a in weekly_alerts:
        day_key = a.timestamp.strftime("%Y-%m-%d")
        daily_volume[day_key] = daily_volume.get(day_key, 0) + 1
    daily_timeseries = sorted([{"date": k, "count": v} for k, v in daily_volume.items()], key=lambda x: x["date"])

    # Top alert types
    type_counts = {}
    for a in alerts:
        t = a.type or "unknown"
        type_counts[t] = type_counts.get(t, 0) + 1
    top_types = sorted([{"type": k, "count": v} for k, v in type_counts.items()], key=lambda x: -x["count"])[:5]

    # Top source IPs
    ip_counts = {}
    for a in alerts:
        ip = a.source_ip or "unknown"
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    top_ips = sorted([{"ip": k, "count": v} for k, v in ip_counts.items()], key=lambda x: -x["count"])[:5]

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
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    now = datetime.datetime.now(datetime.timezone.utc)
    alerts = db.query(models.Alert).all()
    incidents = db.query(models.Incident).all()

    # MTTR: avg time from created to closed for closed incidents
    closed_incidents = [i for i in incidents if i.status == "closed" and i.closed_at and i.created_at]
    mttr = None
    if closed_incidents:
        total_seconds = sum((i.closed_at - i.created_at).total_seconds() for i in closed_incidents)
        mttr = round(total_seconds / len(closed_incidents))

    # MTTD: avg time from created to first acknowledgment (status change)
    acknowledged = [a for a in alerts if a.status != "new" and a.updated_at and a.timestamp]
    mttd = None
    if acknowledged:
        total_seconds = sum((a.updated_at - a.timestamp).total_seconds() for a in acknowledged)
        mttd = round(total_seconds / len(acknowledged))

    # SLA breach: alerts still "new" after 24h
    sla_breach = sum(1 for a in alerts if a.status == "new" and a.timestamp and (now - a.timestamp).total_seconds() > 86400)

    # Alert volume last 30 days by day
    thirty_days_ago = now - datetime.timedelta(days=30)
    thirty_day_alerts = [a for a in alerts if a.timestamp and a.timestamp >= thirty_days_ago]
    daily_volume = {}
    for a in thirty_day_alerts:
        day_key = a.timestamp.strftime("%Y-%m-%d")
        daily_volume[day_key] = daily_volume.get(day_key, 0) + 1
    volume_30d = sorted([{"date": k, "count": v} for k, v in daily_volume.items()], key=lambda x: x["date"])

    # Per-analyst stats
    analyst_counts = {}
    for a in alerts:
        assignee = a.assignee or "unassigned"
        if assignee not in analyst_counts:
            analyst_counts[assignee] = {"assigned": 0, "resolved": 0}
        analyst_counts[assignee]["assigned"] += 1
        if a.status in ("resolved", "dismissed"):
            analyst_counts[assignee]["resolved"] += 1
    analyst_stats = [{"analyst": k, "assigned": v["assigned"], "resolved": v["resolved"]} for k, v in analyst_counts.items()]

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
