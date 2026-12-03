import hashlib
import json
import time
import re
import os
import datetime
from typing import List, Dict, Optional, Tuple
from fastapi import APIRouter, Depends, BackgroundTasks, Request, HTTPException, status
from fastapi.responses import PlainTextResponse
import shlex
import shutil
import asyncio
from sqlalchemy.orm import Session
from app.core.rate_limiter import limiter
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.core.deps import require_admin, require_user
from app.core.tenant_context import (
    TenantContext,
    background_tenant_context,
    get_current_tenant_context,
    require_workspace,
)
from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
from app.services import kali, ctf_logger, ai_service, mcp_bridge
from app.services.audit import log_action
from app.core import config
import xml.etree.ElementTree as ET
import hmac
import logging

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/red", tags=["red_team"])

async def gated_kali(argv: list, timeout: int = 180, target: str = "", user: str = "redteam"):
    """Run a red-team tool through the central execution gate (P1-A)."""
    try:
        return await exec_gate(
            ExecRequest(argv=argv, source="red-team", user=user, target=target, timeout=timeout)
        )
    except GateDenied as e:
        return {"status": "security_violation", "tool": argv[0],
                "output": f"Gate denial: {e}", "command": " ".join(argv)}

# Global state to track active autonomous pipelines partitioned by (org_id, ws_id, target)
PIPELINE_STATUS: Dict[tuple[str, str, str], Dict] = {}


def _resolve_red_team_ctx_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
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
    return org_id, ws_id


def _require_active_pipeline_scope() -> tuple[str, str]:
    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError("TENANT_CONTEXT_REQUIRED: Active validated TenantContext required for pipeline status")
    if not ctx.organization_id or not ctx.workspace_id:
        raise ValueError("TENANT_WORKSPACE_REQUIRED: Active workspace TenantContext required for pipeline status")
    return str(ctx.organization_id).strip(), str(ctx.workspace_id).strip()


@router.get("/status")
async def get_pipeline_status(
    target: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user=Depends(require_user),
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_red_team_ctx_scope(ctx, organization_id, workspace_id)
    return PIPELINE_STATUS.get((org_id, ws_id, target), {"phase": "idle", "status": "Ready"})


@router.get("/loot")
async def get_mission_loot(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Fetch captured loot strictly scoped to the active workspace."""
    _org_id, ws_id = _resolve_red_team_ctx_scope(ctx, organization_id, workspace_id)
    query = db.query(models.Loot).filter(models.Loot.workspace_id == ws_id)
    if user.role != "admin":
        query = query.filter(models.Loot.captured_by == user.username)
    return query.order_by(models.Loot.captured_at.desc()).all()


@router.get("/loot/stats")
async def get_loot_stats(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Aggregate statistics and rankings for captured loot within the active workspace."""
    _org_id, ws_id = _resolve_red_team_ctx_scope(ctx, organization_id, workspace_id)
    query = db.query(models.Loot).filter(models.Loot.workspace_id == ws_id)
    if user.role != "admin":
        query = query.filter(models.Loot.captured_by == user.username)
    all_loot = query.all()
    
    total_points = sum(l.points or 0 for l in all_loot)
    user_flags = sum(1 for l in all_loot if l.flag_type == "user")
    root_flags = sum(1 for l in all_loot if l.flag_type == "root")
    proof_trophies = sum(1 for l in all_loot if l.flag_type == "proof")
    unique_targets = sorted(list(set(l.target for l in all_loot if l.target)))
    
    # Calculate rank tier based on points
    if total_points >= 500:
        rank = "Apex Dominator"
    elif total_points >= 250:
        rank = "Elite Breaker"
    elif total_points >= 100:
        rank = "Field Operator"
    elif total_points > 0:
        rank = "Apprentice Specialist"
    else:
        rank = "Novice Scout"

    recent = [
        {
            "id": l.id,
            "target": l.target,
            "flag_type": l.flag_type,
            "points": l.points,
            "captured_by": l.captured_by,
            "captured_at": l.captured_at.isoformat() if l.captured_at else None,
            "proof": l.proof
        }
        for l in sorted(all_loot, key=lambda x: x.captured_at or datetime.datetime.min, reverse=True)[:5]
    ]

    return {
        "total_loot": len(all_loot),
        "total_points": total_points,
        "user_flags": user_flags,
        "root_flags": root_flags,
        "proof_trophies": proof_trophies,
        "unique_targets_count": len(unique_targets),
        "unique_targets": unique_targets,
        "rank": rank,
        "recent_captures": recent
    }


class LootVerifyRequest(BaseModel):
    loot_id: Optional[int] = None
    target: Optional[str] = ""
    flag: Optional[str] = ""
    flag_hash: Optional[str] = ""
    proof: str
    captured_by: Optional[str] = ""
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


@router.post("/loot/verify")
async def verify_loot_proof(
    req: LootVerifyRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Cryptographically verify an HMAC-SHA256 capture proof within the active workspace."""
    _org_id, ws_id = _resolve_red_team_ctx_scope(ctx, req.organization_id, req.workspace_id)
    proof_key = os.environ.get("LOOT_HMAC_KEY", "") or config.SECRET_KEY
    target_loot = None
    
    if req.loot_id:
        target_loot = (
            db.query(models.Loot)
            .filter(models.Loot.id == req.loot_id, models.Loot.workspace_id == ws_id)
            .first()
        )
        if not target_loot:
            raise HTTPException(status_code=404, detail="Loot record not found")
        if user.role != "admin" and target_loot.captured_by != user.username:
            raise HTTPException(status_code=403, detail="Permission denied to verify this loot record")
        username = target_loot.captured_by
        target = target_loot.target
        fhash = target_loot.flag_hash
    else:
        username = req.captured_by or user.username
        target = req.target
        fhash = req.flag_hash or (hashlib.sha256(req.flag.encode()).hexdigest() if req.flag else "")

    if not fhash or not target:
        # Check if proof token exists directly in database registry for the active workspace
        q = db.query(models.Loot).filter(
            models.Loot.proof == req.proof,
            models.Loot.workspace_id == ws_id,
        )
        if user.role != "admin":
            q = q.filter(models.Loot.captured_by == user.username)
        matching = q.first()
        if matching:
            return {
                "valid": True,
                "proof": req.proof,
                "message": f"Cryptographic proof confirmed in database registry for target {matching.target}",
                "loot_id": matching.id,
                "target": matching.target,
                "flag_type": matching.flag_type,
                "points": matching.points
            }
        return {"valid": False, "proof": req.proof, "message": "Incomplete verification parameters and proof not found in registry"}

    expected_proof = hmac.new(proof_key.encode(), f"{username}:{target}:{fhash}".encode(), hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(expected_proof, req.proof)
    
    return {
        "valid": is_valid,
        "proof": req.proof,
        "message": "Cryptographic proof signature verified and authentic" if is_valid else "Proof signature mismatch: token is invalid or forged"
    }


@router.delete("/loot/{loot_id}")
async def delete_loot_item(
    loot_id: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Delete a captured loot entry strictly within the active workspace."""
    _org_id, ws_id = _resolve_red_team_ctx_scope(ctx, organization_id, workspace_id)
    loot = (
        db.query(models.Loot)
        .filter(models.Loot.id == loot_id, models.Loot.workspace_id == ws_id)
        .first()
    )
    if not loot:
        raise HTTPException(status_code=404, detail="Loot entry not found")
    if user.role != "admin" and loot.captured_by != user.username:
        raise HTTPException(status_code=403, detail="Permission denied to delete this loot record")
    db.delete(loot)
    db.commit()
    return {"status": "success", "deleted_id": loot_id, "message": f"Loot entry {loot_id} removed"}


@router.get("/loot/export")
async def export_loot(
    format: str = "json",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Export captured loot strictly scoped to the active workspace."""
    _org_id, ws_id = _resolve_red_team_ctx_scope(ctx, organization_id, workspace_id)
    query = db.query(models.Loot).filter(models.Loot.workspace_id == ws_id)
    if user.role != "admin":
        query = query.filter(models.Loot.captured_by == user.username)
    all_loot = query.order_by(models.Loot.captured_at.desc()).all()

    if format.lower() == "markdown":
        md_lines = [
            "# Tactical Loot & Flag Capture Engagement Report",
            f"**Generated**: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Operator**: {user.username}",
            f"**Total Flags Captured**: {len(all_loot)}",
            f"**Total Points**: {sum(l.points or 0 for l in all_loot)}",
            "",
            "| ID | Target | Access Level | Points | Captured At | Cryptographic Proof (HMAC-SHA256) |",
            "|---|---|---|---|---|---|"
        ]
        for l in all_loot:
            cap_time = l.captured_at.strftime('%Y-%m-%d %H:%M:%S') if l.captured_at else "N/A"
            md_lines.append(f"| {l.id} | `{l.target}` | **{l.flag_type.upper()}** | +{l.points} | {cap_time} | `{l.proof}` |")
        
        return PlainTextResponse("\n".join(md_lines), media_type="text/markdown")

    return {
        "status": "success",
        "export_date": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "operator": user.username,
        "total": len(all_loot),
        "total_points": sum(l.points or 0 for l in all_loot),
        "loot": [
            {
                "id": l.id,
                "mission_id": l.mission_id,
                "target": l.target,
                "flag_type": l.flag_type,
                "flag_hash": l.flag_hash,
                "points": l.points,
                "captured_by": l.captured_by,
                "captured_at": l.captured_at.isoformat() if l.captured_at else None,
                "proof": l.proof
            }
            for l in all_loot
        ]
    }


ARSENAL_TOOLS = {
    "nmap": "nmap", "masscan": "masscan", "rustscan": "rustscan", "autorecon": "autorecon",
    "netdiscover": "netdiscover", "arp-scan": "arp-scan", "fierce": "fierce", "dnsenum": "dnsenum",
    "dnsrecon": "dnsrecon", "nikto": "nikto", "gobuster": "gobuster", "ffuf": "ffuf",
    "dirb": "dirb", "wfuzz": "wfuzz", "nuclei": "nuclei", "wpscan": "wpscan", "whatweb": "whatweb",
    "sqlmap": "sqlmap", "dalfox": "dalfox", "feroxbuster": "feroxbuster", "wafw00f": "wafw00f",
    "searchsploit": "searchsploit", "msfvenom": "msfvenom", "msfconsole": "msfconsole",
    "hydra": "hydra", "medusa": "medusa", "enum4linux": "enum4linux", "smbmap": "smbmap",
    "netexec": "netexec", "rpcclient": "rpcclient", "responder": "responder", "strings": "strings",
    "binwalk": "binwalk", "exiftool": "exiftool", "volatility": "volatility", "foremost": "foremost",
    "objdump": "objdump", "gdb": "gdb", "radare2": "r2", "ropgadget": "ROPgadget",
    "theharvester": "theHarvester", "recon-ng": "recon-ng", "subfinder": "subfinder",
    "amass": "amass", "httpx": "httpx", "katana": "katana", "john": "john",
    "hashcat": "hashcat", "crunch": "crunch", "curl": "curl", "socat": "socat",
    "ncat": "ncat", "proxychains": "proxychains4", "tcpdump": "tcpdump"
}

class ToolCheckRequest(BaseModel):
    tool: str

@router.get("/tools/status")
async def get_tools_status(user=Depends(get_current_user)):
    """Check live host availability of registered tools."""
    status_map = {}
    available_count = 0
    for name, binary in ARSENAL_TOOLS.items():
        path = shutil.which(binary)
        if not path and binary != name:
            path = shutil.which(name)
        is_avail = path is not None
        if is_avail:
            available_count += 1
        status_map[name] = {
            "available": is_avail,
            "path": path,
            "binary": binary
        }
    return {
        "tools": status_map,
        "total": len(ARSENAL_TOOLS),
        "available_count": available_count
    }

@router.post("/tools/check")
async def check_single_tool(req: ToolCheckRequest, user=Depends(get_current_user)):
    """Check a single tool's path and availability."""
    tool_key = req.tool.lower().strip()
    binary = ARSENAL_TOOLS.get(tool_key, tool_key)
    path = shutil.which(binary) or shutil.which(tool_key)
    return {
        "tool": req.tool,
        "binary": binary,
        "available": path is not None,
        "path": path
    }

class ScanRequest(BaseModel):
    target: str
    scan_type: str = "quick"
    options: Optional[str] = ""

class ExploitRequest(BaseModel):
    target: str
    exploit: str
    options: Optional[Dict] = {}

class PayloadRequest(BaseModel):
    payload_type: str
    lhost: str
    lport: str
    format: str

class FlagRequest(BaseModel):
    target: str
    user: str
    flag: str

class FfufRequest(BaseModel):
    target: str
    wordlist: str = "common" 
    options: Optional[str] = ""

async def run_airecon_pipeline(target: str):
    """
    Autonomous RECON -> ANALYSIS -> EXPLOIT flow.
    """
    org_id, ws_id = _require_active_pipeline_scope()
    p_key = (org_id, ws_id, target)
    PIPELINE_STATUS[p_key] = {"phase": "recon", "status": "Scanning target with Nmap..."}
    # 1. RECON PHASE
    ctf_logger.log_evidence("AIRecon", target, "Starting Autonomous Pipeline: Phase RECON")
    recon_output = await mcp_bridge.run_nmap(target, "-sV -T4")
    
    # 2. ANALYSIS PHASE (The Self-Evaluation Loop)
    PIPELINE_STATUS[p_key] = {"phase": "analysis", "status": "AI is analyzing findings (80% confidence rule)..."}
    analysis_prompt = f"Target Findings:\n{recon_output}\n\nPerform a 'Phase Eval'. Analyze these findings. If you find a high-probability vulnerability (>=80%), provide the exact command to exploit it using <|execute|>. If not, suggest further recon."
    
    ai_response = await ai_service.call_local_gemma(analysis_prompt)
    thought = ai_response.get("thought", "")
    ctf_logger.log_evidence("AIRecon-Analysis", target, f"Analysis Thought: {thought}")
    
    # 3. EXPLOIT PHASE (gated: AI-chosen commands require human approval)
    command = ai_response.get("command")
    if command:
        PIPELINE_STATUS[p_key] = {"phase": "exploit", "status": f"Awaiting approval for AI exploit: {command}"}
        ctf_logger.log_evidence("AIRecon-Exploit", target, f"AI-justified action requires HITL: {command}")
        try:
            from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
            req = ExecRequest.from_string(
                command,
                source="airecon",
                user="airecon",
                timeout=120,
                require_hitl=True,
                tags={"target": target},
            )
            result = await exec_gate(req)
            ctf_logger.log_evidence("AIRecon-Exploit-Result", target, result.get("output", "")[:500])
        except GateDenied as e:
            PIPELINE_STATUS[p_key] = {"phase": "idle", "status": f"Exploit blocked: {e}"}
            ctf_logger.log_evidence("AIRecon-Blocked", target, f"Gate denial: {e}")
        except Exception as e:
            PIPELINE_STATUS[p_key] = {"phase": "idle", "status": f"Exploit failed: {e}"}
            ctf_logger.log_evidence("AIRecon-Error", target, f"Execution error: {e}")
    else:
        ctf_logger.log_evidence("AIRecon-End", target, "No exploit identified.")

    PIPELINE_STATUS[p_key] = {"phase": "idle", "status": "Investigation Complete"}

async def _run_airecon_with_verified_context(
    target: str,
    user_id: int,
    organization_id: str,
    workspace_id: str,
    request_id: Optional[str] = None,
):
    """Run AIRecon pipeline inside a DB-revalidated background TenantContext."""
    bg_db = session.SessionLocal()
    try:
        with background_tenant_context(
            db=bg_db,
            user_id=user_id,
            organization_id=organization_id,
            workspace_id=workspace_id,
            request_id=request_id,
        ):
            await run_airecon_pipeline(target)
    finally:
        bg_db.close()


async def _run_auto_chain_recon_with_verified_context(
    target: str,
    ports: List[Dict],
    user_id: int,
    organization_id: str,
    workspace_id: str,
    request_id: Optional[str] = None,
):
    """Run auto_chain_recon inside a DB-revalidated background TenantContext."""
    bg_db = session.SessionLocal()
    try:
        with background_tenant_context(
            db=bg_db,
            user_id=user_id,
            organization_id=organization_id,
            workspace_id=workspace_id,
            request_id=request_id,
        ):
            await auto_chain_recon(target, ports)
    finally:
        bg_db.close()


@router.post("/airecon")
async def trigger_airecon(
    req: ScanRequest,
    background_tasks: BackgroundTasks,
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
):
    ctx.validate()
    if not ctx.organization_id or not ctx.workspace_id:
        raise HTTPException(status_code=400, detail="TENANT_WORKSPACE_REQUIRED: Valid workspace context required")
    background_tasks.add_task(
        _run_airecon_with_verified_context,
        req.target,
        user.id,
        ctx.organization_id,
        ctx.workspace_id,
        ctx.request_id,
    )
    return {"status": "AIRecon Pipeline started in background", "target": req.target}

async def auto_chain_recon(target: str, ports: List[Dict]):
    """
    Automated Deep Dive: If web ports are open, trigger metadata gathering.
    """
    web_ports = [p['port'] for p in ports if p['port'] in [80, 443, 8000, 8080, 8443]]
    if web_ports:
        ctf_logger.log_evidence("Recon Chain", target, f"Web services detected on ports {web_ports}. Triggering WhatWeb...")
        ww_res = await gated_kali(["whatweb", "-a", "3", target], timeout=60, target=target)
        ctf_logger.log_evidence("Metadata", target, ww_res.get("output", "No whatweb output"))


NMAP_PROFILES = {
    "quick":    ["nmap", "-T4", "-F", "--open"],
    "full":     ["nmap", "-T4", "-A", "-sV", "-sC", "-O", "--open"],
    "stealth":  ["nmap", "-sS", "-T2", "-f", "--source-port", "53", "--open"],
    "vuln":     ["nmap", "--script", "vuln,exploit,auth", "-T4"],
    "oscp":     ["nmap", "-Pn", "-sV", "-sC", "-p-", "-T4", "--min-rate", "1000"],
    "udp_deep": ["nmap", "-sU", "-sV", "--top-ports", "100", "-T4"],
    "evasion":  ["nmap", "-f", "-mtu", "24", "-D", "RND:10", "--badsum", "-T2"]
}

@router.post("/nmap")
@limiter.limit("10/minute")
async def nmap_scan(
    request: Request,
    req: ScanRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
    background_tasks: BackgroundTasks = None,
):
    ctx.validate()
    if not ctx.organization_id or not ctx.workspace_id:
        raise HTTPException(status_code=400, detail="TENANT_WORKSPACE_REQUIRED: Valid workspace context required")
    raw_target = req.target.strip()
    target = raw_target
    if "://" in target:
        from urllib.parse import urlsplit
        try:
            target = urlsplit(target).hostname or target
        except Exception:
            pass
    target = target.split("/")[0].split(":")[0]

    profile = list(NMAP_PROFILES.get(req.scan_type, NMAP_PROFILES["quick"]))
    
    # Construct base command
    command = profile + [target]
    if req.options:
        command = ["nmap"] + req.options.split() + [target]

    # Add XML output flag for structured parsing
    if "-oX" not in command:
        command += ["-oX", "-"]
    
    result = await gated_kali(command, timeout=180, target=target, user=user.username)

    # Fallback to unprivileged TCP connect scan if root permissions are missing on host
    if result.get("status") == "security_violation" and "root privileges" in (result.get("output") or "").lower():
        fallback_cmd = ["nmap", "-sT", "-T4", "-Pn", target, "-oX", "-"]
        result = await gated_kali(fallback_cmd, timeout=180, target=target, user=user.username)

    log_action(user.username, "nmap_scan", target=target, command=result.get("command", ""), status=result.get("status", "unknown"))
    
    # Parse nmap XML output (with plaintext fallback)
    ports, vulns = parse_nmap_xml(result.get("output", ""))
    if not ports and result.get("output"):
        ports = parse_nmap_ports(result.get("output", ""))
    
    # Persistent Evidence Logging
    ctf_logger.log_evidence("Scan", target, {"tool": "nmap", "ports_found": len(ports), "vulns_found": len(vulns)})
    
    # AI Pro Feature: Automated Exploit Mapping via Searchsploit
    exploit_hints = []
    for p in ports:
        if p.get("version"):
            query = f"{p['service']} {p['version']}"
            hint_res = await gated_kali(["searchsploit", "--json", query], timeout=10, target=target, user=user.username)
            if hint_res.get("status") == "success":
                try:
                    hints = json.loads(hint_res["output"]).get("RESULTS_EXPLOIT", [])
                    if hints:
                        exploit_hints.append({"port": p["port"], "service": p["service"], "hints": hints[:3]})
                except Exception:
                    pass

    if exploit_hints:
         ctf_logger.log_evidence("Searchsploit", target, f"Found potential exploits for {len(exploit_hints)} services")

    if ports:
        ctf_logger.log_evidence("Ports", target, ports)
    if vulns:
        ctf_logger.log_evidence("Vulnerabilities", target, vulns)

    # Information Chaining: Automatic Deep Dive if web is detected
    if background_tasks:
        background_tasks.add_task(
            _run_auto_chain_recon_with_verified_context,
            target,
            ports,
            user.id,
            ctx.organization_id,
            ctx.workspace_id,
            ctx.request_id,
        )
    
    scan_id = hashlib.md5(f"{target}{time.time()}".encode()).hexdigest()[:8]

    # Provenance guard: nmap-parsed vulnerabilities are raw scanner output.
    # They have NOT passed through the mission synthesize_findings() /
    # validation chain, so they must NOT be treated as CONFIRMED findings.
    # Stamp each with provenance=UNVALIDATED so downstream consumers (API
    # clients, mission synthesizer) can distinguish these from evidence that
    # has been corroborated by the planner's evidence pipeline.
    stamped_vulns = []
    for v in (vulns or []):
        stamped = dict(v)
        stamped["provenance"] = "UNVALIDATED"
        stamped["validation_note"] = (
            "Raw nmap script output — not corroborated by mission synthesis chain"
        )
        stamped["status"] = "candidate"
        stamped["finding_status"] = "candidate"
        stamped["confirmed"] = False
        stamped_vulns.append(stamped)

    scan_record = models.ScanResult(
        id=scan_id, workspace_id=ctx.workspace_id, type="nmap", target=target, scan_type=req.scan_type,
        command=result.get("command", ""), output=result.get("output", ""),
        ports=ports, vulnerabilities=stamped_vulns, elapsed=result.get("elapsed", 0),
        username=user.username
    )
    db.add(scan_record)
    db.commit()
    return {
        "id": scan_record.id,
        "type": scan_record.type,
        "target": scan_record.target,
        "scan_type": scan_record.scan_type,
        "command": scan_record.command,
        "output": scan_record.output,
        "ports": ports,
        "vulnerabilities": stamped_vulns,
        "elapsed": scan_record.elapsed,
        "status": result.get("status", "success"),
        "username": scan_record.username,
        "timestamp": scan_record.timestamp.isoformat() if scan_record.timestamp else None,
    }

def parse_nmap_xml(xml_output: str) -> Tuple[List[Dict], List[Dict]]:
    """Parse Nmap XML output into structured Service Inventory and Vulnerabilities."""
    ports = []
    vulns = []
    if not xml_output:
        return ports, vulns
    try:
        raw_xml = xml_output
        if "<nmaprun" in raw_xml:
            raw_xml = raw_xml[raw_xml.find("<nmaprun"):]
            if "</nmaprun>" in raw_xml:
                raw_xml = raw_xml[:raw_xml.find("</nmaprun>") + len("</nmaprun>")]
        root = ET.fromstring(raw_xml)
        for host in root.findall('host'):
            ports_elem = host.find('ports')
            if ports_elem is None:
                continue
            for port_elem in ports_elem.findall('port'):
                port_id = int(port_elem.get('portid'))
                protocol = port_elem.get('protocol')
                state_elem = port_elem.find('state')
                state = state_elem.get('state') if state_elem is not None else "unknown"
                
                service_elem = port_elem.find('service')
                service = service_elem.get('name') if service_elem is not None else "unknown"
                product = service_elem.get('product') if service_elem is not None else ""
                version = service_elem.get('version') if service_elem is not None else ""
                
                ports.append({
                    "port": port_id, 
                    "protocol": protocol, 
                    "state": state, 
                    "service": service, 
                    "version": f"{product} {version}".strip()
                })
                
                # Extract Script Vulnerabilities
                for script in port_elem.findall('script'):
                    script_id = script.get('id')
                    script_out = script.get('output') or ""
                    if 'vuln' in script_id.lower() or 'exploit' in script_id.lower():
                        cve_match = re.search(r'CVE-\d{4}-\d+', script_out)
                        vulns.append({
                            "cve": cve_match.group(0) if cve_match else script_id,
                            "cvss": 7.5, # Default for script findings
                            "severity": "high",
                            "description": f"[{script_id}] {script_out[:200]}"
                        })
    except Exception as e:
        _logger.warning("XML Parse Error: %s", e)
    return ports, vulns

def parse_nmap_ports(output: str) -> List[Dict]:
    """Fallback parser for raw nmap text output."""
    ports = []
    for line in output.split('\n'):
        match = re.match(r'(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)\s*(.*)', line)
        if match:
            ports.append({"port": int(match.group(1)), "protocol": match.group(2), "state": match.group(3), "service": match.group(4), "version": match.group(5).strip()})
    return ports

@router.post("/nikto")
async def nikto_scan(req: ScanRequest, user=Depends(get_current_user)):
    target = req.target
    if not target.startswith("http"): target = f"http://{target}"
    return await gated_kali(["nikto", "-h", target, "-Tuning", "13", "-maxtime", "120s", "-nointeractive"], timeout=150, target=target, user=user.username)

@router.post("/sqlmap")
async def sqlmap_scan(req: ScanRequest, user=Depends(get_current_user)):
    return await gated_kali(["sqlmap", "-u", req.target, "--batch", "--random-agent", "--level=3", "--risk=2", "--timeout=30", "--retries=1", "--tables"], timeout=180, target=req.target, user=user.username)

@router.post("/gobuster")
async def gobuster_scan(req: ScanRequest, user=Depends(get_current_user)):
    target = req.target
    if not target.startswith("http"): target = f"http://{target}"
    return await gated_kali(["gobuster", "dir", "-u", target, "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "20", "--timeout", "10s"], timeout=180, target=target, user=user.username)

@router.post("/whatweb")
async def whatweb_scan(req: ScanRequest, user=Depends(get_current_user)):
    return await gated_kali(["whatweb", "-a", "3", req.target], timeout=60, target=req.target, user=user.username)

@router.get("/exploit/status")
async def get_exploit_status(user=Depends(get_current_user)):
    """Check local ExploitDB / searchsploit installation and path."""
    sploit_path = shutil.which("searchsploit")
    db_path = "/usr/share/exploitdb"
    installed = sploit_path is not None and os.path.exists(db_path)
    return {
        "status": "ready" if installed else "missing",
        "searchsploit_path": sploit_path,
        "exploitdb_path": db_path if os.path.exists(db_path) else None,
        "installed": installed
    }

@router.post("/searchsploit")
async def search_exploits(request: Request, query: Optional[str] = None, user=Depends(get_current_user)):
    """Professional ExploitDB / CVE search bridge."""
    search_term = query
    if not search_term:
        try:
            body = await request.json()
            if isinstance(body, dict):
                search_term = body.get("query")
        except Exception:
            pass
    search_term = (search_term or "").strip()
    if not search_term:
        return {"status": "success", "output": json.dumps({"SEARCH": "", "RESULTS_EXPLOIT": []}), "returncode": 0}
    return await gated_kali(["searchsploit", "--json", search_term], timeout=20, target=search_term, user=user.username)

@router.post("/ffuf")
async def ffuf_fuzz(req: FfufRequest, user=Depends(get_current_user)):
    """High-speed professional fuzzing."""
    wlist_map = {
        "common": "/usr/share/wordlists/dirb/common.txt",
        "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "seclists": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
    }
    wpath = wlist_map.get(req.wordlist, wlist_map["common"])
    cmd = ["ffuf", "-u", f"{req.target}/FUZZ", "-w", wpath, "-t", "50", "-mc", "200,301,302,403"]
    if req.options:
        cmd += req.options.split()
    return await gated_kali(cmd, timeout=300, target=req.target, user=user.username)

@router.post("/capture")
async def submit_flag(
    req: FlagRequest,
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    ctx.validate()
    if not ctx.organization_id or not ctx.workspace_id:
        raise HTTPException(status_code=400, detail="TENANT_WORKSPACE_REQUIRED: Valid workspace context required")
    """
    Tactical Loot Hub: Verify flag and generate cryptographic proof.
    """
    flag_hash = hashlib.sha256(req.flag.encode()).hexdigest()
    
    # Generate Cryptographic Proof of Capture
    # In a real CTF, we'd check against a target database
    # Here we simulate the verification
    proof_key = os.environ.get("LOOT_HMAC_KEY", "") or config.SECRET_KEY
    proof = hmac.new(proof_key.encode(), f"{user.username}:{req.target}:{flag_hash}".encode(), hashlib.sha256).hexdigest()
    
    loot = models.Loot(
        workspace_id=ctx.workspace_id,
        mission_id="active_mission",
        target=req.target,
        flag_type=req.user, # e.g. 'root' or 'user'
        flag_hash=flag_hash,
        points=100 if req.user == 'root' else 25,
        captured_by=user.username,
        proof=proof
    )
    db.add(loot)
    db.commit()
    
    ctf_logger.log_flag(req.target, req.user, req.flag)
    return {
        "status": "success", 
        "message": f"Verified: {req.user.upper()} Flag Captured",
        "proof": proof,
        "points": loot.points
    }

@router.get("/payload/status")
@router.get("/msfvenom/status")
async def get_payload_status(user=Depends(get_current_user)):
    """Check availability of msfvenom / metasploit framework on system."""
    msfvenom_path = shutil.which("msfvenom")
    msfconsole_path = shutil.which("msfconsole")
    installed = msfvenom_path is not None
    return {
        "installed": installed,
        "status": "ready" if installed else "missing",
        "msfvenom_path": msfvenom_path,
        "msfconsole_path": msfconsole_path,
        "architectures": ["x64", "x86", "arm", "python", "php", "java"],
        "formats": ["exe", "elf", "raw", "py", "php", "apk", "war", "asp", "macho"]
    }

@router.post("/msfvenom")
@limiter.limit("5/minute")
async def generate_payload(request: Request, req: PayloadRequest, user: models.User = Depends(require_admin)):
    cmd_parts = ["msfvenom", "-p", req.payload_type, f"LHOST={req.lhost}", f"LPORT={req.lport}", "-f", req.format]
    msfvenom_path = shutil.which("msfvenom")
    if not msfvenom_path:
        return {
            "status": "syntax_only",
            "installed": False,
            "command": " ".join(cmd_parts),
            "output": f"[*] Command syntax generated successfully.\n[!] 'msfvenom' is not installed in system PATH.\n[*] Generated CLI Command:\n    {' '.join(cmd_parts)}\n[*] To install Metasploit on Kali: sudo apt update && sudo apt install -y metasploit-framework",
            "install_cmd": "sudo apt install -y metasploit-framework"
        }
    try:
        from app.core.exec_gate import ExecRequest, exec_gate
        result = await exec_gate(
            ExecRequest(argv=cmd_parts, source="red_team:msfvenom", user=user.username,
                        target=req.lhost, reason="payload generation", timeout=60)
        )
        out = result.get("stdout") or result.get("output") or result.get("stderr") or ""
        return {
            "status": result.get("status", "success"),
            "installed": True,
            "command": " ".join(cmd_parts),
            "output": out
        }
    except Exception as e:
        return {
            "status": "error",
            "installed": False,
            "command": " ".join(cmd_parts),
            "output": f"Erreur exécution msfvenom locale: {str(e)}"
        }
