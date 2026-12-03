import shutil
import datetime
from fastapi import APIRouter, Depends, Query, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from app.core.deps import require_user, get_current_user

router = APIRouter(dependencies=[Depends(require_user)])

CTF_TOOLS = [
    "curl", "nmap", "sqlmap", "gobuster", "ffuf", "objdump",
    "gdb", "strings", "file", "ghidra", "hashcat", "john",
    "binwalk", "tshark", "python3"
]

class CTFWorkflowRequest(BaseModel):
    goal: str
    target: Optional[str] = ""
    category: Optional[str] = ""

class CTFExportRequest(BaseModel):
    playbook: Dict[str, Any]
    format: Optional[str] = "markdown"

@router.get("/ctf-workflow/status")
async def get_ctf_workflow_status(user=Depends(get_current_user)):
    """Check availability of challenge solving toolkit across 7 categories."""
    tools_status = {}
    available_count = 0
    for tool in CTF_TOOLS:
        is_avail = shutil.which(tool) is not None
        if is_avail:
            available_count += 1
        tools_status[tool] = is_avail

    return {
        "status": "ready",
        "engine": "CTF Tactical Playbook v4.1",
        "tools": tools_status,
        "available_tools_count": available_count,
        "total_tools_count": len(CTF_TOOLS),
        "categories_count": 7
    }

@router.post("/ctf-workflow/run")
async def run_ctf_workflow(req: CTFWorkflowRequest, user=Depends(get_current_user)):
    """Execute tactical challenge triage, reconnaissance probes, and recommendations."""
    if not req.goal or not req.goal.strip():
        raise HTTPException(status_code=400, detail="Challenge goal or description is required")
    from app.services.ctf_workflow import run_ctf_workflow as ctf_run
    result = await ctf_run(req.goal.strip(), req.target.strip() if req.target else "", req.category.strip() if req.category else "")
    return result

@router.get("/ctf-workflow/categories")
async def list_ctf_categories():
    """List supported competition categories and names."""
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    return {"categories": mgr.list_categories()}

@router.get("/ctf-workflow/category/{category}")
async def get_ctf_category(category: str):
    """Retrieve methodology, checklist, and recommended tools for category."""
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    info = mgr.get_workflow(category)
    return info

@router.get("/ctf-workflow/hint/{category}")
async def get_ctf_hint(category: str, step: int = 0):
    """Retrieve contextual step-by-step hint for category checklist."""
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    result = mgr.get_hint(category, step)
    return {"hint": result}

@router.post("/ctf-workflow/detect")
async def detect_ctf_category_endpoint(body: dict):
    """Classify challenge category from objective description and target."""
    from app.services.ctf_workflow import detect_ctf_category
    goal = body.get("goal", "")
    target = body.get("target", "")
    category = detect_ctf_category(goal, target)
    return {"category": category}

@router.post("/ctf-workflow/export")
async def export_ctf_playbook(req: CTFExportRequest, format: str = Query("markdown"), user=Depends(get_current_user)):
    """Export challenge solving playbook as Markdown writeup template or JSON."""
    pb = req.playbook
    goal = pb.get("goal", "CTF Challenge")
    target = pb.get("target", "Local / Remote Target")
    category = pb.get("category", "General").upper()
    info = pb.get("info", {})
    recon_steps = pb.get("recon_steps", [])
    tactical = pb.get("tactical_recommendations", [])
    fmt = (req.format or format).lower()

    if fmt == "markdown":
        md = [
            f"# CTF Challenge Playbook & Writeup Template",
            f"**Objective**: `{goal}`",
            f"**Discipline Category**: `{category}`",
            f"**Target**: `{target}`",
            f"**Operator**: {user.username}",
            f"**Generated**: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "",
            "## 1. Challenge Overview & Methodology",
            f"**Description**: {info.get('description', 'N/A')}",
            "",
            f"**Methodology Workflow**: {info.get('methodology', 'N/A')}",
            "",
            "**Recommended Tools**: " + ", ".join(f"`{t}`" for t in info.get("common_tools", [])),
            "",
            "## 2. Attack & Triage Checklist",
        ]
        for idx, item in enumerate(info.get("checklist", []), 1):
            md.append(f"- [ ] **Step {idx}**: {item}")

        md.append("")
        md.append("## 3. Reconnaissance Probes & Output")
        if not recon_steps:
            md.append("*No initial probe commands executed for this target.*")
        else:
            for s in recon_steps:
                cmd = s.get("command", "")
                rc = s.get("return_code", 0)
                out = s.get("output", "")
                md.append(f"### Probe: `{cmd}` (RC {rc})")
                md.append("```text")
                md.append(out[:1500] if out else "(No output)")
                md.append("```")

        md.append("")
        md.append("## 4. Tactical Recommendations")
        if isinstance(tactical, list) and tactical:
            for t in tactical:
                if isinstance(t, dict):
                    md.append(f"- **{t.get('title', 'Tactic')}**: {t.get('description', '')} (Tool: `{t.get('tool', 'standard')}`)")
                else:
                    md.append(f"- {str(t)}")
        elif isinstance(tactical, dict):
            for k, v in tactical.items():
                md.append(f"- **{k}**: {str(v)}")
        else:
            md.append("*Standard playbook actions recommended above.*")

        return PlainTextResponse("\n".join(md), media_type="text/markdown")

    return {
        "status": "success",
        "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "playbook": pb
    }
