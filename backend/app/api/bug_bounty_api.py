import shutil
import datetime
from fastapi import APIRouter, Depends, Query, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from app.core.deps import require_user, get_current_user

router = APIRouter(dependencies=[Depends(require_user)])

BB_TOOLS = {
    "nmap": "nmap",
    "whatweb": "whatweb",
    "curl": "curl",
    "gobuster": "gobuster",
    "ffuf": "ffuf",
    "dirb": "dirb",
    "nuclei": "nuclei",
    "sqlmap": "sqlmap",
    "python3": "python3"
}

class BountyScanRequest(BaseModel):
    target: str
    phases: str = ""

class BountyExportRequest(BaseModel):
    report: Dict[str, Any]
    format: Optional[str] = "markdown"

@router.get("/bugbounty/status")
async def get_bug_bounty_status(user=Depends(get_current_user)):
    """Check availability of bug bounty tools and engine status."""
    tool_status = {}
    available_count = 0
    for name, bin_name in BB_TOOLS.items():
        is_avail = shutil.which(bin_name) is not None
        if is_avail:
            available_count += 1
        tool_status[name] = is_avail

    return {
        "status": "ready",
        "engine": "NEXUS v4.1 Autonomous Pipeline",
        "tools": tool_status,
        "available_tools_count": available_count,
        "total_tools_count": len(BB_TOOLS),
        "phases_count": 6
    }

@router.get("/bugbounty/phases")
async def list_bug_bounty_phases():
    """List the 6 modular assessment phases in the bug bounty pipeline."""
    from app.services.bug_bounty import BB_PHASES
    return {"phases": BB_PHASES}

@router.post("/bugbounty/scan")
async def start_bug_bounty_scan(req: BountyScanRequest, user=Depends(get_current_user)):
    """Launch multi-phase bug bounty assessment against target."""
    if not req.target or not req.target.strip():
        raise HTTPException(status_code=400, detail="Target host or URL is required")
    from app.services.bug_bounty import run_bug_bounty_scan as bb_run, parse_bb_phases
    phase_list = parse_bb_phases(req.phases)
    result = await bb_run(req.target.strip(), phase_list)
    return result

@router.post("/bugbounty/export")
async def export_bug_bounty_report(req: BountyExportRequest, format: str = Query("markdown"), user=Depends(get_current_user)):
    """Export bug bounty scan results as Markdown or JSON."""
    report = req.report
    target = report.get("target", "Target System")
    scan_id = report.get("id", "bb_scan")
    phases_completed = report.get("phases_completed", "0/6")
    elapsed = report.get("elapsed_seconds", 0)
    fmt = (req.format or format).lower()

    if fmt == "markdown":
        md = [
            f"# Bug Bounty Assessment & Vulnerability Audit Report",
            f"**Target**: `{target}`",
            f"**Audit ID**: `{scan_id}`",
            f"**Date**: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Operator**: {user.username}",
            f"**Phases Evaluated**: {phases_completed}",
            f"**Execution Time**: {elapsed}s",
            "",
            "## 1. Executive Summary",
            f"The autonomous security assessment pipeline evaluated target `{target}` across {phases_completed} phases.",
            "All commands were validated and authorized under the platform execution gate policy.",
            "",
            "## 2. Phase-by-Phase Findings",
        ]

        phases_dict = report.get("phases", {})
        for pname, pdata in phases_dict.items():
            title = pdata.get("title", pname.capitalize())
            status = pdata.get("status", "unknown").upper()
            findings = pdata.get("findings", [])
            md.append(f"### Phase: {title} ({status})")
            if not findings:
                md.append("*No findings or raw command output recorded for this phase.*")
            else:
                for idx, f in enumerate(findings, 1):
                    cmd = f.get("command", "")
                    rc = f.get("return_code", 0)
                    out = f.get("output", "")
                    md.append(f"#### Probe #{idx}: `{cmd}` (Exit Code: {rc})")
                    md.append("```text")
                    md.append(out[:1500] if out else "(No output)")
                    md.append("```")
            md.append("")

        return PlainTextResponse("\n".join(md), media_type="text/markdown")

    return {
        "status": "success",
        "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "report": report
    }

