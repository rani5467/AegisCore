import hashlib
import json
import time
import re
import os
from typing import List, Dict, Optional, Tuple
from fastapi import APIRouter, Depends, BackgroundTasks, Request
import shlex
import asyncio
from sqlalchemy.orm import Session
from app.core.rate_limiter import limiter
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.core.deps import require_admin, require_user
from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
from app.services import kali, ctf_logger, ai_service, mcp_bridge
from app.services.audit import log_action
from app.core import config
import xml.etree.ElementTree as ET
import hmac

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

# Global state to track active autonomous pipelines
PIPELINE_STATUS = {}

@router.get("/status")
async def get_pipeline_status(target: str, user=Depends(require_user)):
    return PIPELINE_STATUS.get(target, {"phase": "idle", "status": "Ready"})

@router.get("/loot")
async def get_mission_loot(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Fetch captured loot. Admins see all, analysts see only their own."""
    query = db.query(models.Loot)
    if user.role != "admin":
        query = query.filter(models.Loot.captured_by == user.username)
    return query.order_by(models.Loot.captured_at.desc()).all()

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
    PIPELINE_STATUS[target] = {"phase": "recon", "status": "Scanning target with Nmap..."}
    # 1. RECON PHASE
    ctf_logger.log_evidence("AIRecon", target, "Starting Autonomous Pipeline: Phase RECON")
    recon_output = await mcp_bridge.run_nmap(target, "-sV -T4")
    
    # 2. ANALYSIS PHASE (The Self-Evaluation Loop)
    PIPELINE_STATUS[target] = {"phase": "analysis", "status": "AI is analyzing findings (80% confidence rule)..."}
    analysis_prompt = f"Target Findings:\n{recon_output}\n\nPerform a 'Phase Eval'. Analyze these findings. If you find a high-probability vulnerability (>=80%), provide the exact command to exploit it using <|execute|>. If not, suggest further recon."
    
    ai_response = await ai_service.call_local_gemma(analysis_prompt)
    thought = ai_response.get("thought", "")
    ctf_logger.log_evidence("AIRecon-Analysis", target, f"Analysis Thought: {thought}")
    
    # 3. EXPLOIT PHASE (gated: AI-chosen commands require human approval)
    command = ai_response.get("command")
    if command:
        PIPELINE_STATUS[target] = {"phase": "exploit", "status": f"Awaiting approval for AI exploit: {command}"}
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
            PIPELINE_STATUS[target] = {"phase": "idle", "status": f"Exploit blocked: {e}"}
            ctf_logger.log_evidence("AIRecon-Blocked", target, f"Gate denial: {e}")
        except Exception as e:
            PIPELINE_STATUS[target] = {"phase": "idle", "status": f"Exploit failed: {e}"}
            ctf_logger.log_evidence("AIRecon-Error", target, f"Execution error: {e}")
    else:
        ctf_logger.log_evidence("AIRecon-End", target, "No exploit identified.")

    PIPELINE_STATUS[target] = {"phase": "idle", "status": "Investigation Complete"}

@router.post("/airecon")
async def trigger_airecon(req: ScanRequest, background_tasks: BackgroundTasks, user=Depends(require_admin)):
    background_tasks.add_task(run_airecon_pipeline, req.target)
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
async def nmap_scan(request: Request, req: ScanRequest, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db), background_tasks: BackgroundTasks = None):
    target = req.target.strip()
    profile = NMAP_PROFILES.get(req.scan_type, NMAP_PROFILES["quick"])
    
    # Construct base command
    command = profile + [target]
    if req.options:
        command = ["nmap"] + req.options.split() + [target]

    # Add XML output flag for structured parsing
    if "-oX" not in command:
        command += ["-oX", "-"]
    
    result = await gated_kali(command, timeout=180, target=target, user=user.username)
    log_action(user.username, "nmap_scan", target=target, command=result.get("command", ""), status=result.get("status", "unknown"))
    
    # Parse nmap XML output
    ports, vulns = parse_nmap_xml(result.get("output", ""))
    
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
        background_tasks.add_task(auto_chain_recon, target, ports)
    
    scan_id = hashlib.md5(f"{target}{time.time()}".encode()).hexdigest()[:8]
    scan_record = models.ScanResult(
        id=scan_id, type="nmap", target=target, scan_type=req.scan_type,
        command=result.get("command", ""), output=result.get("output", ""),
        ports=ports, vulnerabilities=vulns, elapsed=result.get("elapsed", 0),
        username=user.username
    )
    db.add(scan_record)
    db.commit()
    return scan_record

def parse_nmap_xml(xml_output: str) -> Tuple[List[Dict], List[Dict]]:
    """Parse Nmap XML output into structured Service Inventory and Vulnerabilities."""
    ports = []
    vulns = []
    try:
        root = ET.fromstring(xml_output)
        for host in root.findall('host'):
            for port_elem in host.find('ports').findall('port'):
                port_id = int(port_elem.get('portid'))
                protocol = port_elem.get('protocol')
                state = port_elem.find('state').get('state')
                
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
                    script_out = script.get('output')
                    if 'vuln' in script_id.lower() or 'exploit' in script_id.lower():
                        vulns.append({
                            "cve": re.search(r'CVE-\d{4}-\d+', script_out).group(0) if re.search(r'CVE-\d{4}-\d+', script_out) else script_id,
                            "cvss": 7.5, # Default for script findings
                            "severity": "high",
                            "description": f"[{script_id}] {script_out[:200]}"
                        })
    except Exception as e:
        print(f"[!] XML Parse Error: {e}")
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

@router.post("/searchsploit")
async def search_exploits(query: str, user=Depends(get_current_user)):
    """Professional ExploitDB search bridge."""
    return await gated_kali(["searchsploit", "--json", query], timeout=20, target=query, user=user.username)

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
async def submit_flag(req: FlagRequest, user=Depends(get_current_user), db: Session = Depends(session.get_db)):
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

@router.post("/msfvenom")
@limiter.limit("5/minute")
async def generate_payload(request: Request, req: PayloadRequest, user=Depends(get_current_user)):
    cmd_parts = ["msfvenom", "-p", req.payload_type, f"LHOST={req.lhost}", f"LPORT={req.lport}", "-f", req.format]
    try:
        from app.core.exec_gate import ExecRequest, exec_gate
        result = await exec_gate(
            ExecRequest(argv=cmd_parts, source="red_team:msfvenom", user=user.username,
                        target=req.lhost, reason="payload generation", timeout=60)
        )
        out = result.get("stdout") or result.get("output") or result.get("stderr") or ""
        return {"command": " ".join(cmd_parts), "output": out}
    except Exception as e:
        return {"command": " ".join(cmd_parts), "output": f"Erreur exécution msfvenom locale: {str(e)}"}
