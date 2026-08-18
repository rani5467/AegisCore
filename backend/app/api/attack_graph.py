from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db import models, session
from app.api.auth import get_current_user
from fastapi.responses import JSONResponse
from app.nexus.attack_graph import build_attack_graph, cvss_score
from app.services.sarif import build_sarif, findings_from_scans
from app.services.mcp_bridge import list_mcp_tools

router = APIRouter(prefix="/graph", tags=["attack_graph"])

@router.get("/attack")
async def get_attack_graph(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Build an attack graph from all scan findings."""
    query = db.query(models.ScanResult)
    if user.role != "admin":
        query = query.filter(models.ScanResult.username == user.username)
    scans = query.order_by(models.ScanResult.timestamp.desc()).limit(50).all()

    findings = []
    for s in scans:
        ports_data = s.ports or []
        if isinstance(ports_data, list):
            for p in ports_data:
                findings.append({
                    "tool": "nmap",
                    "port": p.get("port"),
                    "service": p.get("service", ""),
                    "target": s.target,
                    "timestamp": str(s.timestamp) if s.timestamp else "",
                })
        vulns = s.vulnerabilities or []
        if isinstance(vulns, list):
            for v in vulns:
                findings.append({
                    "tool": "nuclei",
                    "cve": v.get("cve", ""),
                    "severity": v.get("severity", "medium"),
                    "target": s.target,
                    "port": v.get("port", 0),
                })

    graph = build_attack_graph(findings)

    scored = []
    for v in findings:
        if "cve" in v:
            scored.append({"cve": v.get("cve", ""), "cvss": cvss_score(v.get("severity", "medium")), "target": v.get("target", "")})

    return {
        "graph": graph,
        "total_nodes": len(graph["nodes"]),
        "total_edges": len(graph["edges"]),
        "findings_count": len(findings),
        "cvss_scores": scored[:20],
    }

@router.get("/sarif")
async def export_sarif(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Export all scan findings as SARIF v2.1.0."""
    query = db.query(models.ScanResult)
    if user.role != "admin":
        query = query.filter(models.ScanResult.username == user.username)
    scans = query.order_by(models.ScanResult.timestamp.desc()).limit(100).all()
    findings = findings_from_scans(scans)
    sarif = build_sarif(findings)
    return JSONResponse(content=sarif, headers={"Content-Disposition": "attachment; filename=hexstrike-results.sarif"})

@router.get("/tools")
async def list_tools(user: models.User = Depends(get_current_user)):
    """List all available MCP tools with descriptions."""
    tools = await list_mcp_tools()
    return {"total": len(tools), "tools": tools}
