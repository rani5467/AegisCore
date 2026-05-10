from datetime import datetime
from fastapi import APIRouter, Depends
from app.api.auth import get_current_user
from app.services import kali

router = APIRouter(prefix="/api/terminal", tags=["terminal"])

ALLOWED_COMMANDS = {
    "nmap", "nikto", "sqlmap", "hydra", "gobuster", "whatweb",
    "enum4linux", "fierce", "dnsenum", "dnsrecon", "whois", "dig",
    "curl", "wget", "nc", "netcat", "tcpdump", "masscan",
    "wpscan", "dirb", "dirbuster", "ffuf", "wfuzz",
    "hashcat", "john", "crunch", "medusa",
    "aircrack-ng", "reaver", "wash", "airmon-ng", "airodump-ng", "iw", "ip", "nmcli", "iwconfig",
    "msfvenom", "msfconsole",
    "openssl", "ssh", "sshpass", "sudo",
    "ping", "traceroute", "arp-scan", "netdiscover",
    "host", "nslookup", "theHarvester", "recon-ng",
    "nuclei", "dalfox",
    "python3", "python", "bash", "sh", "ls", "cat", "grep", "awk", "sed", "echo", "whoami", "id", "env", "dmesg",
    "tshark", "tcpdump", "capinfos", "ghidra", "ghidraHeadless", "ghidraheadless", "analyzeHeadless", "analyzeheadless", "r2", "radare2", "objdump", "nm", "readelf", "strings", "file", "binwalk", "gdb",
    "find", "locate", "which", "whereis", "head", "tail", "sort", "uniq", "wc", "cut", "tr", "base64", "openssl", "md5sum", "sha1sum", "sha256sum",
    "nc", "netcat", "curl", "wget", "pip", "pip3", "apt", "apt-get", "strace", "ltrace", "gdbserver", "xargs", "printf", "bc", "expr"
}

@router.post("/exec")
async def terminal_exec(request: dict, user=Depends(get_current_user)):
    """Execute Kali Linux command (restricted to security tools)"""
    command_str = request.get("command", "").strip()
    if not command_str: return {"output": "", "status": "empty"}
    
    parts = command_str.split()
    base_cmd = parts[0].lower()
    
    if base_cmd not in ALLOWED_COMMANDS:
        return {"output": f"⛔ Commande '{base_cmd}' non autorisée.", "status": "blocked"}
    
    result = await kali.run_kali_tool(parts, timeout=120)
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
                    "command": f"python3 {os.path.join(skills_dir, f)} {target or '127.0.0.1'}"
                })
    
    return {"suggestions": skills}

