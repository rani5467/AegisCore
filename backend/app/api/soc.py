from typing import List, Dict, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
import datetime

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

@router.get("/alerts")
async def get_alerts(
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    type: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: Optional[str] = Query("newest"),
):
    query = db.query(models.Alert)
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
    return {"alerts": [
        {
            "id": a.id, "severity": a.severity, "type": a.type,
            "source_ip": a.source_ip, "description": a.description,
            "timestamp": a.timestamp.isoformat(), "status": a.status,
            "assignee": a.assignee, "updated_at": a.updated_at.isoformat() if a.updated_at else None
        } for a in db_alerts
    ], "total": len(db_alerts)}

@router.put("/alerts/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    req: StatusUpdateRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.status = req.status
    alert.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    return {"status": "ok", "alert_id": alert_id, "new_status": req.status}

@router.put("/alerts/{alert_id}/assign")
async def assign_alert(
    alert_id: str,
    req: AssignRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.assignee = req.assignee
    alert.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    return {"status": "ok", "alert_id": alert_id, "assignee": req.assignee}

@router.post("/alerts/bulk")
async def bulk_update_alerts(
    req: BulkStatusRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    now = datetime.datetime.now(datetime.timezone.utc)
    updated = db.query(models.Alert).filter(models.Alert.id.in_(req.ids)).update(
        {"status": req.status, "updated_at": now}, synchronize_session=False
    )
    db.commit()
    return {"status": "ok", "updated": updated}

@router.post("/rules")
async def add_rule(req: RuleRequest, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    import hashlib, time
    rule_id = hashlib.md5(f"{req.condition}{time.time()}".encode()).hexdigest()[:8]
    rule = models.AutomationRule(id=rule_id, condition=req.condition, action=req.action, priority=req.priority, created_by=user.username)
    db.add(rule)
    db.commit()
    return rule

@router.get("/rules")
async def get_rules(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    query = db.query(models.AutomationRule)
    if user.role != "admin":
        query = query.filter(models.AutomationRule.created_by == user.username)
    return {"rules": query.all()}

@router.get("/audit")
async def get_audit_log(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """View audit log. Admins see all, analysts see only own actions."""
    query = db.query(models.AuditLog).order_by(models.AuditLog.timestamp.desc()).limit(100)
    if user.role != "admin":
        query = query.filter(models.AuditLog.username == user.username)
    return {"audit": [
        {"id": a.id, "username": a.username, "action": a.action, "target": a.target, "command": a.command, "status": a.status, "timestamp": a.timestamp.isoformat()}
        for a in query.all()
    ]}

@router.get("/evidence")
async def get_evidence(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    import os
    evidence_file = os.path.join(os.getcwd(), "evidence_log.md")
    evidence_list = []
    if os.path.exists(evidence_file):
        with open(evidence_file, "r") as f:
            for line in f.readlines():
                if line.startswith("|") and not line.startswith("| Timestamp") and not line.startswith("| :---"):
                    parts = line.split("|")
                    if len(parts) >= 5:
                        timestamp, category, source, data = parts[1].strip(), parts[2].strip(), parts[3].strip(), parts[4].strip()
                        evidence_list.append(f"[{category}] {source} - {data}")
    return list(reversed(evidence_list))[:5]
