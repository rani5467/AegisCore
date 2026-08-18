import hashlib
import re
import os
import asyncio
import time
from typing import List, Dict, Optional
from datetime import datetime
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.services import ai_service
from app.api.ws import broadcast
from app.core import exec_gate as _gate_module
from app.core.exec_gate import ExecRequest, GateDenied

# --- Autonomous Quarantine State ---
# Tracks: IP -> {"count": int, "first_seen": float}
SCAN_MONITOR = {}
BLOCK_HISTORY = set()

router = APIRouter(prefix="/blue", tags=["blue_team"])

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

async def _gated(argv: List[str], user: str = "system", reason: str = "blue-team action"):
    """Route a blue-team command through the authoritative exec gate."""
    req = ExecRequest(argv=list(argv), source="blue-team", user=user,
                      target="", reason=reason, timeout=60)
    return await _gate_module.exec_gate(req)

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
    result = await _gated(["iptables", "-L", "INPUT", "-n"],
                          user=user.username if user else "system")
    return {"rules": (result.get("stdout") or result.get("output") or result.get("stderr") or "")}

@router.post("/firewall/block")
async def block_ip(req: FirewallRequest, user=Depends(get_current_user)):
    try:
        result = await _gated(["iptables", "-A", "INPUT", "-s", req.ip, "-j", "DROP"],
                              user=user.username if user else "system")
    except GateDenied as e:
        return {"status": "security_violation", "output": f"Gate denial: {e}"}
    out = result.get("stdout") or result.get("stderr") or ""
    return {"status": "success", "message": out or f"{req.ip} blocked in iptables"}

@router.post("/forensic/metadata")
async def analyze_metadata(filepath: str, mission_id: str = "default_mission", user=Depends(get_current_user)):
    """Extract metadata using exiftool and index as forensic evidence."""
    from pathlib import Path
    from app.core.paths import check_operation, SafePathError
    resolved = Path(filepath).resolve()
    try:
        check_operation(str(resolved), "read")
    except SafePathError as e:
        return {"status": "error", "output": f"Path not allowed: {e}"}
    try:
        result = await _gated(["exiftool", str(resolved)],
                              user=user.username if user else "system")
    except GateDenied as e:
        return {"status": "error", "output": f"Gate denial: {e}"}
    out = result.get("stdout") or result.get("output") or result.get("stderr") or ""
    if result.get("returncode") == 0:
        from app.nexus import memory
        try:
            memory.store_evidence(int(time.time()), [f"Forensic Metadata for {filepath}:\n{out}"])
        except Exception:
            pass
    return {"status": "success", "output": out}

@router.get("/logs")
async def incident_logs(user=Depends(get_current_user)):
    _log_path = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/syslog"
    result = await _gated(["cat", _log_path],
                          user=user.username if user else "system")
    out = result.get("stdout") or result.get("stderr") or "Log vide ou permission refusée."
    return {"logs": out}

@router.post("/network-scan")
async def network_ping_sweep(req: NetScanRequest, user=Depends(get_current_user)):
    return await _gated(["nmap", "-sn", req.target],
                        user=user.username if user else "system")

@router.post("/emergency-lockdown")
async def emergency_lockdown(user=Depends(get_current_user)):
    """Drop ALL incoming traffic except localhost — real iptables lockdown."""
    cmds = [
        ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-j", "DROP"],
    ]
    results = []
    for argv in cmds:
        result = await _gated(argv, user=user.username if user else "system")
        results.append(result.get("stdout") or result.get("stderr") or "OK")
    return {"status": "lockdown_active", "message": "All incoming traffic dropped. Only localhost and established connections allowed.", "details": results}

@router.get("/blacklist")
async def get_blacklist(user=Depends(get_current_user)):
    """Fetch real-time iptables blocks with line numbers for parsing."""
    result = await _gated(["iptables", "-L", "INPUT", "-n", "--line-numbers"],
                          user=user.username if user else "system")
    lines = (result.get("stdout") or "").splitlines()

    blocks = []
    for line in lines[2:]:
        parts = line.split()
        if len(parts) >= 5 and parts[1] == "DROP":
            blocks.append({
                "num": parts[0],
                "target": parts[1],
                "ip": parts[4],
                "timestamp": datetime.now().isoformat()
            })
    return {"blacklist": blocks}

@router.delete("/firewall/unblock/{ip}")
async def unblock_ip(ip: str, user=Depends(get_current_user)):
    """Remove a block from iptables."""
    try:
        await _gated(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                     user=user.username if user else "system")
    except GateDenied as e:
        return {"status": "security_violation", "output": f"Gate denial: {e}"}

    if ip in BLOCK_HISTORY:
        BLOCK_HISTORY.remove(ip)

    return {"status": "success", "message": f"Unblocked {ip}"}

async def discover_local_network(db: Session, username: str) -> list:
    """Auto-discover neighbors via ip neigh + ip route (no sudo needed)."""
    import re, hashlib, time
    seen_ips = set()
    assets = []

    # 1. ip neigh (shows recently contacted hosts — no root)
    try:
        result = await _gated(["ip", "neigh"], user=username or "system")
        stdout = result.get("stdout") or ""
        for line in stdout.splitlines():
            parts = line.split()
            if parts and re.match(r'\d+\.\d+\.\d+\.\d+', parts[0]):
                ip = parts[0]
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    assets.append({"ip": ip, "source": "ip_neigh", "mac": parts[2] if len(parts) > 2 and re.match(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', parts[2], re.I) else None})
    except Exception:
        pass

    # 2. ip route — derive the local subnet for the TCP sweep
    try:
        result = await _gated(["ip", "route"], user=username or "system")
        stdout = result.get("stdout") or ""
        subnet = None
        for line in stdout.splitlines():
            m = re.match(r'(\d+\.\d+\.\d+)\.0/24\s+dev\s+(\S+)', line)
            if m:
                subnet = m.group(1) + ".0/24"
        if not subnet:
            for line in stdout.splitlines():
                m = re.match(r'default via \d+\.\d+\.\d+\.\d+.*src (\d+\.\d+\.\d+)\.\d+', line)
                if m:
                    subnet = m.group(1) + ".0/24"

        if subnet:
            base_ip = subnet.split('/')[0].rsplit('.', 1)[0]
            loop = asyncio.get_running_loop()
            from concurrent.futures import ThreadPoolExecutor

            def tcp_ping(ip: str):
                for port in (80, 443, 22, 8080, 445, 139, 554, 5000, 8443, 3000):
                    try:
                        import socket
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.3)
                        r = s.connect_ex((ip, port))
                        s.close()
                        if r == 0 or r == 111 or r == 113:
                            return ip
                    except Exception:
                        pass
                return None

            with ThreadPoolExecutor(max_workers=50) as pool:
                futs = []
                for i in range(1, 255):
                    ip = f"{base_ip}.{i}"
                    if ip not in seen_ips:
                        futs.append(loop.run_in_executor(pool, tcp_ping, ip))
                for fut in futs:
                    ip = await fut
                    if ip:
                        seen_ips.add(ip)
                        assets.append({"ip": ip, "source": "tcp_ping", "mac": None})
    except Exception:
        pass

    # Store as ScanResult so they appear in dashboard stats
    existing = {r.target for r in db.query(models.ScanResult).all()}
    for a in assets:
        if a["ip"] not in existing:
            sr_id = hashlib.md5(f"{a['ip']}{time.time()}".encode()).hexdigest()[:12]
            sr = models.ScanResult(
                id=sr_id, target=a["ip"], scan_type="auto_discover",
                command="auto", output=a.get("mac") or "", username=username,
            )
            db.add(sr)
    db.commit()
    return assets

@router.get("/assets")
async def get_assets(force: bool = False, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Return assets discovered from scan results + live neighbor discovery."""
    query = db.query(models.ScanResult)
    if user.role != "admin":
        query = query.filter(models.ScanResult.username == user.username)
    scan_results = query.all()
    assets = []
    seen = set()

    if force:
        for s in scan_results:
            if s.scan_type == "auto_discover":
                db.delete(s)
        db.commit()
        scan_results = [s for s in scan_results if s.scan_type != "auto_discover"]

    for s in scan_results:
        if s.target not in seen:
            seen.add(s.target)
            name = s.target.replace('.', '-')
            assets.append({
                "id": s.id, "ip": s.target,
                "name": f"Host-{name}",
                "tool": getattr(s, 'scan_type', 'unknown'),
                "status": "discovered",
                "timestamp": s.timestamp.isoformat() if s.timestamp else None,
            })

    if not assets or force:
        live = await discover_local_network(db, user.username)
        for a in live:
            if a["ip"] not in seen:
                seen.add(a["ip"])
            assets.append({
                "id": a["ip"], "ip": a["ip"],
                "name": f"Host-{a['ip'].replace('.', '-')}",
                "tool": a.get("source", "neighbor"),
                "status": "discovered",
                "timestamp": None,
            })
    return {"assets": assets}

@router.post("/discover")
async def force_discover(user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """Force re-scan the local network and return updated assets."""
    live = await discover_local_network(db, user.username)
    seen = set()
    assets = []
    for s in db.query(models.ScanResult).all():
        if s.target not in seen:
            seen.add(s.target)
            assets.append({
                "id": s.id, "ip": s.target,
                "name": f"Host-{s.target.replace('.', '-')}",
                "tool": s.scan_type or "auto_discover",
                "status": "discovered",
                "timestamp": s.timestamp.isoformat() if s.timestamp else None,
            })
    for a in live:
        if a["ip"] not in seen:
            seen.add(a["ip"])
            assets.append({
                "id": a["ip"], "ip": a["ip"],
                "name": f"Host-{a['ip'].replace('.', '-')}",
                "tool": a.get("source", "neighbor"),
                "status": "discovered",
                "timestamp": None,
            })
    return {"assets": assets}

@router.post("/monitor")
async def monitor_and_quarantine(request: LogAnalysisRequest, user: models.User = Depends(get_current_user), db: Session = Depends(session.get_db)):
    """
    Ingest logs and autonomously block high-threat actors.
    Pattern: 100+ ports in < 10s or high AI threat score.
    """
    log_text = request.log
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', log_text)
    if not ips:
        return {"status": "no_ip_found"}

    attacker_ip = ips[0]
    if attacker_ip in BLOCK_HISTORY:
        return {"status": "already_blocked", "ip": attacker_ip}

    # 1. Track Scan Intensity
    now = datetime.now().timestamp()
    if attacker_ip not in SCAN_MONITOR:
        SCAN_MONITOR[attacker_ip] = {"count": 0, "first_seen": now}

    port_matches = re.findall(r'port \d+|scan|syn', log_text.lower())
    SCAN_MONITOR[attacker_ip]["count"] += len(port_matches) or 1

    elapsed = now - SCAN_MONITOR[attacker_ip]["first_seen"]
    intensity_trigger = False

    if elapsed > 0 and elapsed < 10 and SCAN_MONITOR[attacker_ip]["count"] >= 100:
        intensity_trigger = True

    # 2. AI Threat Scoring (LiteLLM) with Graceful Degradation
    threat_score = 0
    reasoning = "High-intensity scan pattern detected."
    ai_status = "active"

    try:
        prompt = f"Analyze this log for malicious intent and return ONLY a JSON object with 'score' (0-100) and 'reasoning' (string). Log: {log_text}"
        ai_res = await ai_service.call_local_gemma(prompt)

        import json
        try:
            json_match = re.search(r'\{.*\}', ai_res.get("response", ""), re.DOTALL)
            if json_match:
                data = json.loads(json_match.group(0))
                threat_score = data.get("score", 0)
                reasoning = data.get("reasoning", reasoning)
        except Exception:
            if "high" in ai_res.get("response", "").lower() or "malicious" in ai_res.get("response", "").lower():
                threat_score = 85
    except Exception as e:
        print(f"[!] AI Threat Scoring Unavailable (Rate Limited or Error): {e}")
        ai_status = "degraded"
        if intensity_trigger:
            threat_score = 90
            reasoning = "[HEURISTIC FALLBACK] High-intensity pattern confirmed via log metrics. AI Reasoning bypassed."
        elif len(port_matches) > 10:
            threat_score = 60
            reasoning = "[HEURISTIC FALLBACK] Moderate port activity detected. AI Reasoning bypassed."

    # 3. Decision & Quarantine
    if intensity_trigger or threat_score >= 80:
        try:
            await _gated(["iptables", "-A", "INPUT", "-s", attacker_ip, "-j", "DROP"],
                         user=user.username if user else "system")
        except GateDenied as e:
            return {"status": "security_violation", "output": f"Gate denial: {e}"}

        BLOCK_HISTORY.add(attacker_ip)

        spv_msg = f"🛡️ AUTONOMOUS QUARANTINE: {attacker_ip} blocked. Reason: {reasoning} (Threat Score: {threat_score})"
        try:
            await broadcast("terminal", {
                "type": "quarantine",
                "reasoning_type": "ai" if ai_status == "active" else "heuristic",
                "output": spv_msg,
                "tool": "NEXUS_DEFENSE",
                "status": "security_violation"
            })
        except Exception:
            pass

        alert = models.Alert(
            id=hashlib.md5(f"block_{attacker_ip}_{now}".encode()).hexdigest()[:8],
            severity="critical",
            type="autonomous_block",
            source_ip=attacker_ip,
            description=spv_msg,
            status="active"
        )
        db.add(alert)
        db.commit()

        return {"status": "quarantined", "ip": attacker_ip, "reason": reasoning}

    return {"status": "monitored", "ip": attacker_ip, "intensity": SCAN_MONITOR[attacker_ip]["count"]}