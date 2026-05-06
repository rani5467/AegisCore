from typing import List, Dict, Optional
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user

router = APIRouter(tags=["soc"])

class RuleRequest(BaseModel):
    condition: str
    action: str
    priority: str = "medium"

@router.get("/api/alerts")
async def get_alerts(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    db_alerts = db.query(models.Alert).order_by(models.Alert.timestamp.desc()).all()
    return {"alerts": [
        {
            "id": a.id, "severity": a.severity, "type": a.type,
            "source_ip": a.source_ip, "description": a.description,
            "timestamp": a.timestamp.isoformat(), "status": a.status
        } for a in db_alerts
    ], "total": len(db_alerts)}

@router.post("/api/soc/rules")
async def add_rule(req: RuleRequest, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    import hashlib, time
    rule_id = hashlib.md5(f"{req.condition}{time.time()}".encode()).hexdigest()[:8]
    rule = models.AutomationRule(id=rule_id, condition=req.condition, action=req.action, priority=req.priority, created_by=user.username)
    db.add(rule)
    db.commit()
    return rule

@router.get("/api/soc/rules")
async def get_rules(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    db_rules = db.query(models.AutomationRule).all()
    return {"rules": db_rules}

@router.get("/api/soc/evidence")
async def get_evidence(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    import os
    # Read from real evidence_log.md instead of returning mock data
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
