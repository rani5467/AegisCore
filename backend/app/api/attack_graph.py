from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.db import models, session
from app.api.auth import get_current_user
from app.core.tenant_context import TenantContext, require_workspace
from fastapi.responses import JSONResponse
from app.nexus.attack_graph import build_attack_graph, cvss_score
from app.services.sarif import build_sarif, findings_from_scans
from app.services.mcp_bridge import list_mcp_tools

router = APIRouter(prefix="/graph", tags=["attack_graph"])


def _resolve_graph_ws_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> str:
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
    if organization_id is not None and str(organization_id).strip() != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit organization_id does not match active TenantContext",
        )
    if workspace_id is not None and str(workspace_id).strip() != ws_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit workspace_id does not match active TenantContext",
        )
    return ws_id


@router.get("/chains")
async def get_mission_chains(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    """Phase 6: the latest mission's deterministic attack chains strictly within the active workspace."""
    from app.nexus.attack_chain import mission_chain_snapshot
    ws_id = _resolve_graph_ws_scope(ctx, organization_id, workspace_id)
    snap = mission_chain_snapshot(organization_id=ctx.organization_id, workspace_id=ws_id)
    return {
        "graph": {"nodes": snap["nodes"], "edges": snap["edges"]},
        "mission_id": snap["mission_id"],
        "target": snap["target"],
        "ts": snap["ts"],
        "chains": snap["chains"],
        "summary": snap["summary"],
        "total_nodes": len(snap["nodes"]),
        "total_edges": len(snap["edges"]),
    }

@router.get("/attack")
async def get_attack_graph(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Build an attack graph from scan findings strictly within the active workspace."""
    ws_id = _resolve_graph_ws_scope(ctx, organization_id, workspace_id)
    query = db.query(models.ScanResult).filter(models.ScanResult.workspace_id == ws_id)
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
async def export_sarif(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Export scan findings as SARIF v2.1.0 strictly within the active workspace."""
    ws_id = _resolve_graph_ws_scope(ctx, organization_id, workspace_id)
    query = db.query(models.ScanResult).filter(models.ScanResult.workspace_id == ws_id)
    if user.role != "admin":
        query = query.filter(models.ScanResult.username == user.username)
    scans = query.order_by(models.ScanResult.timestamp.desc()).limit(100).all()
    findings = findings_from_scans(scans)
    sarif = build_sarif(findings)
    return JSONResponse(content=sarif, headers={"Content-Disposition": "attachment; filename=aegiscore-results.sarif"})

@router.get("/tools")
async def list_tools(user: models.User = Depends(get_current_user)):
    """List all available MCP tools with descriptions."""
    tools = await list_mcp_tools()
    return {"total": len(tools), "tools": tools}
