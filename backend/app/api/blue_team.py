import hashlib
import re
import os
import shlex
import asyncio
from typing import List, Dict, Optional
from datetime import datetime
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.services import kali

router = APIRouter(prefix="/api/blue", tags=["blue_team"])

class LogAnalysisRequest(BaseModel):
    log: str

class FirewallRequest(BaseModel):
    ip: str

class NetScanRequest(BaseModel):
    target: str

ALERT_RULES = [
    {"pattern": r"Failed password", "type": "brute_force", "severity": "high", "auto_action": "flag"},
    {"pattern": r"UNION SELECT|OR 1=1|DROP TABLE", "type": "sqli", "severity": "critical", "auto_action": "block"},
    {"pattern": r"<script>|javascript:|onerror=", "type": "xss", "severity": "high", "auto_action": "flag"},
    {"pattern": r"\.\.\/\.\.\/|etc\/passwd|etc\/shadow", "type": "path_traversal", "severity": "critical", "auto_action": "block"},
    {"pattern": r"cmd\.exe|powershell|/bin/sh|/bin/bash", "type": "command_injection", "severity": "critical", "auto_action": "block"},
]

@router.post("/analyze-log")
async def analyze_log(request: LogAnalysisRequest, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    log_text = request.log
    matches = [rule for rule in ALERT_RULES if re.search(rule["pattern"], log_text, re.IGNORECASE)]
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', log_text)
    
    result = {
        "log": log_text, "matches": matches, "ips": ips,
        "severity": max([m["severity"] for m in matches], default="info", key=lambda x: {"critical":4,"high":3,"medium":2,"low":1,"info":0}.get(x,0)),
        "auto_actions": list(set([m["auto_action"] for m in matches])),
        "timestamp": datetime.now().isoformat()
    }
    
    if matches:
        alert_id = hashlib.md5(f"{log_text}{datetime.now().time()}".encode()).hexdigest()[:8]
        alert = models.Alert(id=alert_id, severity=result["severity"], type=matches[0]["type"], source_ip=ips[0] if ips else "unknown", description=f"Détection: {matches[0]['type']} — {log_text[:100]}", status="new", auto_action=result["auto_actions"])
        db.add(alert)
        db.commit()
    
    return result

@router.post("/suricata-rule")
async def generate_suricata_rule(request: dict, user=Depends(get_current_user)):
    attack_type = request.get("type", "generic")
    target = request.get("target", "any")
    rules = {
        "sqli": f'alert http any any -> {target} any (msg:"SQL Injection Detected"; content:"UNION SELECT"; nocase; http_uri; sid:9000001;)',
        "xss": f'alert http any any -> {target} any (msg:"XSS Attack Detected"; content:"<script>"; nocase; http_uri; sid:9000002;)',
        "scan": f'alert tcp any any -> {target} any (msg:"Port Scan Detected"; flags:S; threshold:type both,track by_src,count 20,seconds 5; sid:9000003;)',
    }
    rule = rules.get(attack_type, f'alert tcp any any -> {target} any (msg:"Security Alert - {attack_type}"; sid:9999999;)')
    return {"rule": rule, "type": attack_type, "install_cmd": f'echo \'{rule}\' >> /etc/suricata/rules/cyberai.rules && suricata-update && systemctl restart suricata'}

@router.get("/firewall")
async def get_firewall_rules(user=Depends(get_current_user)):
    cmd = "iptables -L INPUT -n"
    proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    stdout, stderr = await proc.communicate()
    return {"rules": stdout.decode() or stderr.decode()}

@router.post("/firewall/block")
async def block_ip(req: FirewallRequest, user=Depends(get_current_user)):
    cmd = f"sudo iptables -A INPUT -s {shlex.quote(req.ip)} -j DROP"
    proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    stdout, stderr = await proc.communicate()
    return {"status": "success", "message": stdout.decode() or stderr.decode() or f"{req.ip} blocked in iptables"}

@router.post("/forensic")
async def forensic_analysis(request: dict, user=Depends(get_current_user)):
    filepath = request.get("filepath", "")
    return await kali.run_kali_tool(["exiftool", filepath], timeout=30)

@router.get("/logs")
async def incident_logs(user=Depends(get_current_user)):
    cmd = "sudo cat /var/log/auth.log | tail -n 50" if os.path.exists("/var/log/auth.log") else "cat /var/log/syslog | grep -i ssh | tail -n 50"
    proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    stdout, stderr = await proc.communicate()
    out_dec = stdout.decode() or stderr.decode() or "Log vide ou permission refusée."
    return {"logs": out_dec}

@router.post("/network-scan")
async def network_ping_sweep(req: NetScanRequest, user=Depends(get_current_user)):
    return await kali.run_kali_tool(["nmap", "-sn", req.target], timeout=120)

@router.post("/emergency-lockdown")
async def emergency_lockdown(user=Depends(get_current_user)):
    """Drop ALL incoming traffic except localhost — real iptables lockdown."""
    cmds = [
        "sudo iptables -A INPUT -i lo -j ACCEPT",
        "sudo iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
        "sudo iptables -A INPUT -j DROP",
    ]
    results = []
    for cmd in cmds:
        proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await proc.communicate()
        results.append(stdout.decode() or stderr.decode() or "OK")
    return {"status": "lockdown_active", "message": "All incoming traffic dropped. Only localhost and established connections allowed.", "details": results}

@router.get("/assets")
async def get_assets(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Return real assets discovered from scan results."""
    scan_results = db.query(models.ScanResult).all()
    assets = []
    seen = set()
    for s in scan_results:
        if s.target not in seen:
            seen.add(s.target)
            assets.append({
                "id": s.id,
                "ip": s.target,
                "name": f"Host-{s.target.replace('.', '-')}",
                "tool": s.tool,
                "status": s.status,
                "timestamp": s.timestamp.isoformat() if s.timestamp else None,
            })
    return {"assets": assets}
