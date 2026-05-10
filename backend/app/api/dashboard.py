from datetime import datetime
from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session
from app.db import models, session
from app.api.auth import get_current_user
from app.services import kali, report_service
from app.core import config

router = APIRouter(tags=["dashboard"])

@router.get("/api/dashboard/stats")
async def dashboard_stats(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    alerts_count = db.query(models.Alert).count()
    scans_count = db.query(models.ScanResult).count()
    active_threats = db.query(models.Alert).filter(models.Alert.status != "resolved").count()
    unique_hosts = db.query(models.ScanResult.target).distinct().count()

    redis_ok = False
    try:
        import redis
        r = redis.Redis(host=config.REDIS_HOST, port=config.REDIS_PORT, socket_connect_timeout=1)
        redis_ok = r.ping()
    except:
        pass

    return {
        "threats_active": active_threats, "hosts_monitored": unique_hosts,
        "attacks_blocked": db.query(models.Alert).filter(models.Alert.status == "blocked").count(),
        "cve_analyzed": db.query(models.Alert).filter(models.Alert.type == "vulnerability").count(),
        "scan_count": scans_count, "alerts_count": alerts_count,
        "ai_models": {
            "claude": bool(config.CLAUDE_API_KEY), 
            "deepseek": bool(config.DEEPSEEK_API_KEY), 
            "gemini": bool(config.GEMINI_API_KEY),
            "virustotal": bool(config.VIRUSTOTAL_API_KEY)
        },
        "kali_tools": {
            "nmap": kali.check_tool("nmap"),
            "msf": kali.check_tool("msfconsole"),
            "nikto": kali.check_tool("nikto"),
            "sqlmap": kali.check_tool("sqlmap"),
            "hydra": kali.check_tool("hydra"),
            "gobuster": kali.check_tool("gobuster"),
            "hashcat": kali.check_tool("hashcat"),
            "john": kali.check_tool("john")
        },
        "redis_available": redis_ok,
        "timestamp": datetime.now().isoformat()
    }

@router.get("/api/health")
async def health():
    return {"status": "operational", "version": config.VERSION, "platform": config.PLATFORM}

@router.post("/api/report/generate")
async def generate_report(request: dict, user: models.User = Depends(get_current_user)):
    report_type = request.get("type", "pentest")
    target = request.get("target", "192.168.1.0/24")
    findings = request.get("findings", [])
    chat_history = request.get("chat_history", [])
    
    try:
        filepath = report_service.generate_pdf_report(report_type, target, findings, user, chat_history=chat_history)
        from fastapi.responses import FileResponse
        return FileResponse(path=filepath, filename=f"hexstrike_report_{report_type}_{datetime.now().strftime('%Y%m%d%H%M')}.pdf", media_type="application/pdf")
    except Exception as e:
        return {"error": str(e)}
