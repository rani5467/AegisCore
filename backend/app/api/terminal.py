import asyncio
import logging
import re
from datetime import datetime
from fastapi import APIRouter, Depends, Request
from app.api.auth import get_current_user
from app.services import kali
from app.services.audit import log_action
from app.core.rate_limiter import limiter
import shlex

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/terminal", tags=["terminal"])

ALLOWED_COMMANDS = {
    # Reconnaissance / Scanning
    "nmap", "masscan", "rustscan",
    "nikto", "whatweb", "wpscan", "gobuster", "dirb", "dirbuster", "ffuf", "wfuzz", "dalfox", "nuclei",
    "enum4linux", "fierce", "dnsenum", "dnsrecon", "whois", "dig", "host", "nslookup", "theHarvester", "recon-ng",
    "ping", "traceroute", "arp-scan", "netdiscover",
    "run_nmap", "run_feroxbuster", "run_httpx", "run_dirsearch", "run_katana",
    "feroxbuster", "httpx", "dirsearch", "katana",
    # Exploitation
    "sqlmap", "hydra", "medusa", "hashcat", "john", "crunch", "searchsploit",
    "msfvenom",
    # Wireless — aircrack-ng suite
    "aircrack-ng", "airmon-ng", "airodump-ng", "aireplay-ng", "airdecap-ng",
    "airdecloak-ng", "airolib-ng", "besside-ng", "easside-ng", "packetforge-ng",
    "airbase-ng", "airtun-ng", "airserv-ng", "buddy-ng", "ivstools", "airdriver-ng",
    # Wireless — WPA/WPS
    "reaver", "wash", "bully", "pixiewps", "cowpatty", "asleap", "eapmd5pass",
    # Wireless — handshake capture
    "hcxdumptool", "hcxpcapngtool",
    # Wireless — deauth/jamming
    "mdk3", "mdk4",
    # Wireless — automated
    "wifite",
    # Wireless — MAC
    "macchanger",
    # Network
    "iw", "ip", "iwconfig", "iwlist", "iwgetid", "ss", "netstat", "route", "iproute2",
    "rfkill", "ethtool", "wpa_supplicant", "wpa_passphrase", "wpa_cli", "wpa_sycophant",
    "hostapd", "dnsmasq", "dhclient", "dhcpcd",
    "openssl", "ssh", "sshpass", "ssh-keygen",
    # Bluetooth
    "hcitool", "hcidump", "bluelog", "blueranger", "bluesnarfer", "blue_hydra", "gatttool",
    "sdptool", "hciconfig", "hcirename",
    # Remote access (pentesting) — ncat/socat schemas forbid exec/tunnel primitives
    "sshpass", "socat", "ncat", "proxychains",
    # TCP multi-step interaction protocol
    "tcp_interact",
    "curl", "wget",
    # Frameworks
    "bettercap", "kismet", "kismet_capture", "kismet_logtools",
    # Forensics / RE
    "tshark", "tcpdump", "capinfos",
    "strings", "binwalk", "exiftool", "file",
    "objdump", "nm", "readelf", "gdb", "radare2", "r2",
    # Utility
    "ls", "cat", "grep", "awk", "sed", "echo", "whoami", "id", "env",
    "find", "locate", "which", "head", "tail", "sort", "uniq", "wc",
    "cut", "tr", "base64", "md5sum", "sha1sum", "sha256sum",
    "xargs", "printf", "bc", "expr",
    # File operations
    "mkdir", "cp", "mv", "touch", "rm", "ln", "tee",
    # Archive/compression
    "unzip", "zipinfo", "tar", "gzip", "gunzip", "bunzip2", "7z", "7za", "7zr",
    "xz", "unxz",
    # Binary/hex
    "xxd", "hexdump", "od",
}

_INJECTION_PATTERNS = re.compile(r'[;&|`$(){}\n]')

@router.post("/exec")
@limiter.limit("30/minute")
async def terminal_exec(request: Request, body: dict, user=Depends(get_current_user)):
    """Execute Kali Linux command (restricted to security tools).

    Every command is validated by the central execution gate (typed argv
    schemas, risk classification, HITL for non-SAFE_READ classes).
    """
    command_str = body.get("command", "").strip()
    if not command_str: return {"output": "", "status": "empty"}

    if _INJECTION_PATTERNS.search(command_str):
        return {"output": "Command rejected: shell metacharacters not allowed in terminal endpoint", "status": "blocked"}

    parts = shlex.split(command_str)
    if not parts:
        return {"output": "Empty command after parsing", "status": "empty"}
    base_cmd = parts[0].lower()

    log_action(user.username, "terminal_exec", command=command_str, status="started")

    if base_cmd not in ALLOWED_COMMANDS:
        from app.api.ws import broadcast
        msg = f"⛔ Commande '{base_cmd}' non autorisée par la politique de sécurité NEXUS."
        await broadcast("terminal", {"type": "SPV_ALERT", "reason": msg, "command": command_str})
        return {"output": msg, "status": "blocked"}

    # ── Central execution gate (P1-B) ──
    # P0-4: the raw command must NEVER be passed as the authorization target —
    # scope matching would then admit any host mentioned anywhere in the
    # command. The terminal has no mission context, so no target scope is
    # granted; ssh destinations outside the static allowlist are denied.
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    try:
        result = await exec_gate(
            ExecRequest(argv=parts, source="terminal", user=user.username,
                        target="", timeout=120)
        )
    except GateDenied as e:
        await broadcast("terminal", {"type": "SPV_ALERT", "reason": str(e), "command": command_str})
        return {"output": f"⛔ {e}", "status": "blocked"}

    # --- LIVE AI TACTICAL SUGGESTION (non-blocking) ---
    if result.get("status") != "blocked":
        from app.services import ai_service
        from app.api.ws import broadcast

        async def _suggest():
            try:
                analysis_prompt = f"Command: {command_str}\nOutput: {result.get('output', '')[:1000]}\n\nTask: Provide a 1-sentence tactical suggestion for the next command. Use <|execute|> for the suggested command."
                ai_res = await ai_service.call_local_gemma(analysis_prompt)
                suggestion = ai_res.get("response", "Command execution logged.")
                next_cmd = ai_res.get("command", "")
                await broadcast("terminal", {
                    "type": "AI_SUGGESTION",
                    "suggestion": suggestion,
                    "next_command": next_cmd
                })
            except Exception as _e:
                _logger.warning("AI suggestion call failed: %s", _e)

        asyncio.create_task(_suggest())

    return result

@router.get("/suggestions")
async def get_suggestions(target: str = None, user=Depends(get_current_user)):
    """Get suggested commands based on skills architecture"""
    # This could be expanded to use the local_gemma_agent to generate suggestions
    # For now, we return some modular 'skills' based on the directory
    import os
    skills_dir = "backend/app/skills" # Adjust path relative to run root
    if not os.path.exists(skills_dir):
        skills_dir = "app/skills"
    
    skills = []
    if os.path.exists(skills_dir):
        for f in os.listdir(skills_dir):
            if f.endswith(".py") and f != "__init__.py":
                skills.append({
                    "name": f.replace(".py", "").replace("_", " ").title(),
                    "file": f,
                    "command": f"python3 {os.path.join(skills_dir, f)} {shlex.quote(target or '127.0.0.1')}"
                })
    
    return {"suggestions": skills}
