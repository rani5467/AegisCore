import hashlib
import json
import time
import re
from typing import List, Dict, Optional
from fastapi import APIRouter, Depends, BackgroundTasks
import shlex
import asyncio
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.services import kali, ctf_logger, ai_service, mcp_bridge

router = APIRouter(prefix="/api/red", tags=["red_team"])

# Global state to track active autonomous pipelines
PIPELINE_STATUS = {}

@router.get("/status")
async def get_pipeline_status(target: str):
    return PIPELINE_STATUS.get(target, {"phase": "idle", "status": "Ready"})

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
    
    # 3. EXPLOIT PHASE
    command = ai_response.get("command")
    if command:
        PIPELINE_STATUS[target] = {"phase": "exploit", "status": f"Executing AI exploit: {command}"}
        ctf_logger.log_evidence("AIRecon-Exploit", target, f"Executing AI-justified action: {command}")
        if "sqlmap" in command:
             await mcp_bridge.run_sqlmap(target)
        else:
             await kali.run_kali_tool(command.split(), timeout=120)
    else:
        ctf_logger.log_evidence("AIRecon-End", target, "No exploit identified.")

    PIPELINE_STATUS[target] = {"phase": "idle", "status": "Investigation Complete"}

@router.post("/airecon")
async def trigger_airecon(req: ScanRequest, background_tasks: BackgroundTasks):
    background_tasks.add_task(run_airecon_pipeline, req.target)
    return {"status": "AIRecon Pipeline started in background", "target": req.target}

async def auto_chain_recon(target: str, ports: List[Dict]):
    """
    Automated Deep Dive: If web ports are open, trigger metadata gathering.
    """
    web_ports = [p['port'] for p in ports if p['port'] in [80, 443, 8000, 8080, 8443]]
    if web_ports:
        ctf_logger.log_evidence("Recon Chain", target, f"Web services detected on ports {web_ports}. Triggering WhatWeb...")
        ww_res = await kali.run_kali_tool(["whatweb", "-a", "3", target], timeout=60)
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
async def nmap_scan(req: ScanRequest, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db), background_tasks: BackgroundTasks = None):
    target = req.target.strip()
    profile = NMAP_PROFILES.get(req.scan_type, NMAP_PROFILES["quick"])
    command = profile + [target]
    
    if req.options:
        command = ["nmap"] + req.options.split() + [target]
    
    # Broadcast would normally happen via a helper/ws service
    # For now, we skip wait-for-broadcast to focus on structure
    result = await kali.run_kali_tool(command, timeout=180)
    
    # Parse nmap output
    ports = parse_nmap_ports(result.get("output", ""))
    vulns = parse_nmap_vulns(result.get("output", ""))
    
    # Persistent Evidence Logging
    ctf_logger.log_evidence("Scan", target, {"tool": "nmap", "ports_found": len(ports), "vulns_found": len(vulns)})
    
    # AI Pro Feature: Automated Exploit Mapping via Searchsploit
    exploit_hints = []
    for p in ports:
        if p.get("version"):
            query = f"{p['service']} {p['version']}"
            hint_res = await kali.run_kali_tool(["searchsploit", "--json", query], timeout=10)
            if hint_res.get("status") == "success":
                try:
                    hints = json.loads(hint_res["output"]).get("RESULTS_EXPLOIT", [])
                    if hints:
                        exploit_hints.append({"port": p["port"], "service": p["service"], "hints": hints[:3]})
                except: pass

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

def parse_nmap_ports(output: str) -> List[Dict]:
    ports = []
    for line in output.split('\n'):
        match = re.match(r'(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)\s*(.*)', line)
        if match:
            ports.append({"port": int(match.group(1)), "protocol": match.group(2), "state": match.group(3), "service": match.group(4), "version": match.group(5).strip()})
    return ports

def parse_nmap_vulns(output: str) -> List[Dict]:
    vulns = []
    for line in output.split('\n'):
        if 'VULNERABLE' in line or 'CVE-' in line:
            cve_match = re.search(r'CVE-(\d{4}-\d+)', line)
            cve_id = f"CVE-{cve_match.group(1)}" if cve_match else "UNKNOWN"
            cvss_match = re.search(r'(\d+\.\d+)', line)
            cvss = float(cvss_match.group(1)) if cvss_match else 5.0
            severity = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
            vulns.append({"cve": cve_id, "cvss": cvss, "severity": severity, "description": line.strip()})
    return vulns

@router.post("/nikto")
async def nikto_scan(req: ScanRequest, user=Depends(get_current_user)):
    target = req.target
    if not target.startswith("http"): target = f"http://{target}"
    return await kali.run_kali_tool(["nikto", "-h", target, "-Tuning", "13", "-maxtime", "120s", "-nointeractive"], timeout=150)

@router.post("/sqlmap")
async def sqlmap_scan(req: ScanRequest, user=Depends(get_current_user)):
    return await kali.run_kali_tool(["sqlmap", "-u", req.target, "--batch", "--random-agent", "--level=3", "--risk=2", "--timeout=30", "--retries=1", "--tables"], timeout=180)

@router.post("/gobuster")
async def gobuster_scan(req: ScanRequest, user=Depends(get_current_user)):
    target = req.target
    if not target.startswith("http"): target = f"http://{target}"
    return await kali.run_kali_tool(["gobuster", "dir", "-u", target, "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "20", "--timeout", "10s"], timeout=180)

@router.post("/whatweb")
async def whatweb_scan(req: ScanRequest, user=Depends(get_current_user)):
    return await kali.run_kali_tool(["whatweb", "-a", "3", req.target], timeout=60)

@router.post("/searchsploit")
async def search_exploits(query: str, user=Depends(get_current_user)):
    """Professional ExploitDB search bridge."""
    return await kali.run_kali_tool(["searchsploit", "--json", query], timeout=20)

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
    return await kali.run_kali_tool(cmd, timeout=300)

@router.post("/capture")
async def submit_flag(req: FlagRequest, user=Depends(get_current_user)):
    """CTF Flag submission portal."""
    ctf_logger.log_flag(req.target, req.user, req.flag)
    return {"status": "success", "message": f"Flag captured for {req.user} logged in Evidence Log"}

@router.post("/msfvenom")
async def generate_payload(req: PayloadRequest, user=Depends(get_current_user)):
    cmd = f"msfvenom -p {shlex.quote(req.payload_type)} LHOST={shlex.quote(req.lhost)} LPORT={shlex.quote(req.lport)} -f {shlex.quote(req.format)}"
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        out = stdout.decode() or stderr.decode()
        return {"command": cmd, "output": out}
    except Exception as e:
        return {"command": cmd, "output": f"Erreur exécution msfvenom locale: {str(e)}"}
