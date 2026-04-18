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
    # Simple mock/fetch of evidence from the CTF/SOC log
    # For now, we return a list of latest mission activities
    return [
        "Nmap scan completed for target 192.168.1.1 — 10 open ports found.",
        "Searchsploit mapping successfully found 3 exploits for vsftpd 2.3.4.",
        "FFUF directory discovery identified /admin and /backup.",
        "New CTF flag 'USER' captured and logged in persistent storage.",
        "AI Agent Reasoning: Vulnerability CVE-2023-1234 identified as critical."
    ]
