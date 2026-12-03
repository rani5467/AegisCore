import logging
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session
from app.db import models, session
from app.api.auth import get_current_user
from app.core.tenant_context import TenantContext, get_tenant_context
from app.core.rbac import Permission, check_permission
from app.services import kali, report_service
from app.core import config, vault

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

@router.get("/stats")
async def dashboard_stats(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    if ctx.is_workspace_scoped:
        if not check_permission(ctx, Permission.WS_READ):
            raise HTTPException(
                status_code=403,
                detail="PERMISSION_DENIED: User lacks permission 'ws:read'",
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

    alerts_count = alerts_q.count()
    scans_count = scans_q.count()
    active_threats = alerts_q.filter(models.Alert.status != "resolved").count()
    unique_hosts = (
        scans_q.filter(models.ScanResult.target.isnot(None))
        .with_entities(models.ScanResult.target)
        .distinct()
        .count()
    )
    hosts_count = unique_hosts

    redis_ok = False
    try:
        import redis
        r = redis.Redis(host=config.REDIS_HOST, port=config.REDIS_PORT, socket_connect_timeout=1)
        redis_ok = r.ping()
    except Exception as _e:
        _logger.debug("Redis check failed (non-fatal): %s", _e)

    return {
        "threats_active": active_threats,
        "hosts_monitored": hosts_count,
        "attacks_blocked": alerts_q.filter(models.Alert.status == "blocked").count(),
        "cve_analyzed": alerts_q.filter(models.Alert.type == "vulnerability").count(),
        "scan_count": scans_count,
        "alerts_count": alerts_count,
        "ai_models": {
            "claude": bool(config.CLAUDE_API_KEY) or vault.is_provider_configured("claude", db=db, organization_id=ctx.organization_id),
            "deepseek": bool(config.DEEPSEEK_API_KEY) or vault.is_provider_configured("deepseek", db=db, organization_id=ctx.organization_id),
            "gemini": bool(config.GEMINI_API_KEY) or vault.is_provider_configured("gemini", db=db, organization_id=ctx.organization_id),
            "virustotal": bool(config.VIRUSTOTAL_API_KEY) or vault.is_provider_configured("virustotal", db=db, organization_id=ctx.organization_id),
            "grok": bool(config.XAI_API_KEY) or vault.is_provider_configured("grok", db=db, organization_id=ctx.organization_id),
        },
        "kali_tools": {
            "nmap": kali.check_tool("nmap"),
            "msf": kali.check_tool("msfconsole"),
            "nikto": kali.check_tool("nikto"),
            "sqlmap": kali.check_tool("sqlmap"),
            "hydra": kali.check_tool("hydra"),
            "gobuster": kali.check_tool("gobuster"),
            "hashcat": kali.check_tool("hashcat"),
            "john": kali.check_tool("john"),
        },
        "redis_available": redis_ok,
        "timestamp": datetime.now().isoformat(),
    }

@router.post("/dashboard/report/generate")
@router.post("/report/generate-pdf")
@router.post("/report/generate")
async def generate_report(request: dict, user: models.User = Depends(get_current_user)):
    report_type = request.get("type", "pentest")
    target = request.get("target", "192.168.1.0/24")
    findings = request.get("findings", [])
    chat_history = request.get("chat_history", [])
    
    try:
        filepath = await report_service.generate_pdf_report(report_type, target, findings, user, chat_history=chat_history)
        from fastapi.responses import FileResponse
        return FileResponse(path=filepath, filename=f"aegiscore_report_{report_type}_{datetime.now().strftime('%Y%m%d%H%M')}.pdf", media_type="application/pdf")
    except Exception as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=500, detail=f"PDF report generation failed: {str(e)}")

