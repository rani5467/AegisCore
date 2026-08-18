import re
from enum import Enum
from typing import Any


class TargetType(Enum):
    WEB_SERVER = "web_server"
    API = "api"
    DATABASE = "database"
    LINUX_HOST = "linux_host"
    WINDOWS_HOST = "windows_host"
    NETWORK_DEVICE = "network_device"
    MOBILE_APP = "mobile_app"
    CLOUD_SERVICE = "cloud_service"
    CONTAINER = "container"
    FIRMWARE = "firmware"
    CTF_CHALLENGE = "ctf_challenge"
    UNKNOWN = "unknown"


_TARGET_PATTERNS: list[tuple[list[str], TargetType]] = [
    (["web", "http", "https", "apache", "nginx", "iis", "tomcat", "wordpress", "joomla", "drupal", "php", "asp", "jsp", "html"], TargetType.WEB_SERVER),
    (["api", "rest", "graphql", "soap", "endpoint", "swagger", "openapi"], TargetType.API),
    (["sql", "database", "mysql", "postgres", "mongo", "redis", "oracle", "mssql", "elastic"], TargetType.DATABASE),
    (["linux", "unix", "ssh", "bash", "shell", "ubuntu", "debian", "centos", "redhat"], TargetType.LINUX_HOST),
    (["windows", "win", "iis", "smb", "rdp", "ntlm", "kerberos", "active directory", "ad", "exchange"], TargetType.WINDOWS_HOST),
    (["cisco", "router", "switch", "network", "firewall", "fortinet", "palo alto"], TargetType.NETWORK_DEVICE),
    (["android", "ios", "mobile", "app", "apk", "ipa", "xamarin"], TargetType.MOBILE_APP),
    (["aws", "azure", "gcp", "cloud", "s3", "ec2", "lambda", "cloudfront", "iam"], TargetType.CLOUD_SERVICE),
    (["docker", "container", "kubernetes", "k8s", "pod", "cluster", "helm", "registry"], TargetType.CONTAINER),
    (["firmware", "embedded", "iot", "rtos", "binwalk", "uboot", "kernel module"], TargetType.FIRMWARE),
    (["ctf", "challenge", "pwn", "rev", "crypto", "forensic", "root-me", "hackthebox", "tryhackme"], TargetType.CTF_CHALLENGE),
]


_TOOL_EFFECTIVENESS: dict[str, dict[TargetType, float]] = {
    "nmap": {TargetType.WEB_SERVER: 0.7, TargetType.LINUX_HOST: 0.8, TargetType.WINDOWS_HOST: 0.7, TargetType.NETWORK_DEVICE: 0.9, TargetType.CLOUD_SERVICE: 0.3, TargetType.CONTAINER: 0.4, TargetType.DATABASE: 0.5, TargetType.API: 0.4, TargetType.FIRMWARE: 0.3, TargetType.MOBILE_APP: 0.1, TargetType.CTF_CHALLENGE: 0.8},
    "nuclei": {TargetType.WEB_SERVER: 0.9, TargetType.API: 0.8, TargetType.CLOUD_SERVICE: 0.6, TargetType.CONTAINER: 0.4, TargetType.LINUX_HOST: 0.5, TargetType.CTF_CHALLENGE: 0.6},
    "gobuster": {TargetType.WEB_SERVER: 0.8, TargetType.API: 0.5, TargetType.CTF_CHALLENGE: 0.9},
    "ffuf": {TargetType.WEB_SERVER: 0.8, TargetType.API: 0.6, TargetType.CTF_CHALLENGE: 0.9},
    "sqlmap": {TargetType.DATABASE: 0.9, TargetType.WEB_SERVER: 0.7, TargetType.API: 0.6, TargetType.CTF_CHALLENGE: 0.8},
    "hashcat": {TargetType.LINUX_HOST: 0.5, TargetType.WINDOWS_HOST: 0.6, TargetType.CTF_CHALLENGE: 0.9},
    "john": {TargetType.LINUX_HOST: 0.5, TargetType.WINDOWS_HOST: 0.5, TargetType.CTF_CHALLENGE: 0.8},
    "metasploit": {TargetType.LINUX_HOST: 0.7, TargetType.WINDOWS_HOST: 0.8, TargetType.WEB_SERVER: 0.5, TargetType.CTF_CHALLENGE: 0.6},
    "hydra": {TargetType.WEB_SERVER: 0.6, TargetType.LINUX_HOST: 0.7, TargetType.WINDOWS_HOST: 0.5, TargetType.CTF_CHALLENGE: 0.7},
    "whatweb": {TargetType.WEB_SERVER: 0.9, TargetType.API: 0.5, TargetType.CTF_CHALLENGE: 0.8},
    "wpscan": {TargetType.WEB_SERVER: 0.7, TargetType.CTF_CHALLENGE: 0.6},
    "tshark": {TargetType.LINUX_HOST: 0.3, TargetType.WINDOWS_HOST: 0.4, TargetType.CTF_CHALLENGE: 0.7},
    "ghidra": {TargetType.FIRMWARE: 0.9, TargetType.CTF_CHALLENGE: 0.8, TargetType.MOBILE_APP: 0.4},
    "searchsploit": {TargetType.LINUX_HOST: 0.6, TargetType.WINDOWS_HOST: 0.7, TargetType.WEB_SERVER: 0.5, TargetType.CTF_CHALLENGE: 0.7},
    "curl": {TargetType.WEB_SERVER: 0.8, TargetType.API: 0.9, TargetType.CTF_CHALLENGE: 0.7},
    "whatweb": {TargetType.WEB_SERVER: 0.9, TargetType.CTF_CHALLENGE: 0.8},
    "python3": {TargetType.CTF_CHALLENGE: 0.9, TargetType.API: 0.6, TargetType.WEB_SERVER: 0.6, TargetType.LINUX_HOST: 0.7, TargetType.FIRMWARE: 0.5},
}

_STRATEGY_MAP: dict[TargetType, str] = {
    TargetType.WEB_SERVER: "Recon → Tech detection → Directory enum → Vuln scan → Exploit",
    TargetType.API: "Discovery → Schema analysis → Auth testing → Fuzzing → Exploit",
    TargetType.DATABASE: "Port scan → Service detect → Auth bypass → Data extraction → Privilege escalation",
    TargetType.LINUX_HOST: "Port scan → Service enum → OS detect → Credential attack → Privesc",
    TargetType.WINDOWS_HOST: "Port scan → SMB enum → Kerberos attack → Credential dumping → Lateral movement",
    TargetType.NETWORK_DEVICE: "Port scan → SNMP enum → Config extraction → Credential attack → Firmware analysis",
    TargetType.MOBILE_APP: "Static analysis → Dynamic analysis → API intercept → Storage inspection → Decompile",
    TargetType.CLOUD_SERVICE: "Provider detect → Service enum → IAM analysis → Storage audit → Privilege escalation",
    TargetType.CONTAINER: "Registry scan → Image analysis → Runtime inspection → Escape techniques → Cluster enum",
    TargetType.FIRMWARE: "Binary extraction → Filesystem analysis → String search → Decompilation → Vulnerability search",
    TargetType.CTF_CHALLENGE: "Challenge type identification → Tool selection → Stepwise methodology → Flag extraction",
    TargetType.UNKNOWN: "Recon → Enumeration → Discovery → Exploitation → Reporting",
}

_ATTACK_CHAINS: dict[TargetType, list[dict]] = {
    TargetType.WEB_SERVER: [
        {"phase": "Reconnaissance", "tools": ["nmap", "whatweb", "curl"], "description": "Identify open ports, web server tech, and response headers"},
        {"phase": "Content Discovery", "tools": ["gobuster", "ffuf"], "description": "Directory and file brute-forcing to find hidden endpoints"},
        {"phase": "Vulnerability Scanning", "tools": ["nuclei", "nikto"], "description": "Automated vulnerability detection for known CVEs and misconfigs"},
        {"phase": "Deep Exploitation", "tools": ["sqlmap", "metasploit", "python3"], "description": "Targeted exploitation of identified vulnerabilities"},
        {"phase": "Post-Exploitation", "tools": ["python3", "curl"], "description": "Data extraction, persistence, and lateral movement"},
    ],
    TargetType.API: [
        {"phase": "Discovery", "tools": ["curl", "nmap"], "description": "Endpoint discovery, method enumeration (GET/POST/PUT/DELETE)"},
        {"phase": "Schema Analysis", "tools": ["curl", "python3"], "description": "Parameter analysis, response structure, auth mechanism detection"},
        {"phase": "Auth Testing", "tools": ["curl", "python3"], "description": "JWT analysis, token manipulation, OAuth flow testing"},
        {"phase": "Fuzzing", "tools": ["ffuf", "python3"], "description": "Parameter fuzzing, injection testing, rate-limit bypass"},
    ],
    TargetType.CTF_CHALLENGE: [
        {"phase": "Challenge Analysis", "tools": ["file", "strings", "binwalk"], "description": "Identify challenge type, file format, and embedded data"},
        {"phase": "Target Recon", "tools": ["nmap", "curl"], "description": "Port scan, service identification, initial probe"},
        {"phase": "Exploit Development", "tools": ["python3", "ghidra", "objdump"], "description": "Reverse engineering, exploit crafting, payload generation"},
        {"phase": "Flag Extraction", "tools": ["cat", "grep", "python3"], "description": "Extract flag from challenge output or filesystem"},
    ],
    TargetType.LINUX_HOST: [
        {"phase": "Reconnaissance", "tools": ["nmap"], "description": "Port scan, OS detection, service version enumeration"},
        {"phase": "Credential Attack", "tools": ["hydra", "sshpass"], "description": "Brute-force SSH, FTP, or other services"},
        {"phase": "Privilege Escalation", "tools": ["python3", "searchsploit"], "description": "Kernel exploit, sudo abuse, SUID enumeration"},
        {"phase": "Persistence", "tools": ["python3", "sshpass"], "description": "Backdoor installation, key injection, cron job"},
    ],
    TargetType.WINDOWS_HOST: [
        {"phase": "Reconnaissance", "tools": ["nmap"], "description": "Port scan, SMB enumeration, RDP detection"},
        {"phase": "Credential Access", "tools": ["hydra", "john"], "description": "SMB brute-force, Kerberos attacks, NTLM capture"},
        {"phase": "Lateral Movement", "tools": ["python3"], "description": "PsExec, WMI, WinRM abuse"},
        {"phase": "Post-Exploitation", "tools": ["python3"], "description": "Credential dumping, registry extraction, persistence"},
    ],
    TargetType.DATABASE: [
        {"phase": "Discovery", "tools": ["nmap"], "description": "Database port scan, service identification"},
        {"phase": "Authentication", "tools": ["hydra", "sqlmap"], "description": "Default creds, brute-force, SQL injection auth bypass"},
        {"phase": "Extraction", "tools": ["sqlmap", "python3"], "description": "Data dumping, schema enumeration, file read/write"},
    ],
    TargetType.NETWORK_DEVICE: [
        {"phase": "Reconnaissance", "tools": ["nmap"], "description": "Port scan, SNMP enumeration, service discovery"},
        {"phase": "Config Access", "tools": ["hydra", "python3"], "description": "Default credentials, SNMP community strings"},
        {"phase": "Firmware Analysis", "tools": ["binwalk", "strings", "ghidra"], "description": "Firmware extraction, backdoor search, CVE lookup"},
    ],
    TargetType.MOBILE_APP: [
        {"phase": "Static Analysis", "tools": ["strings", "objdump"], "description": "APK/IPA unpacking, manifest analysis, string search"},
        {"phase": "Dynamic Analysis", "tools": ["python3"], "description": "Traffic interception, runtime manipulation, storage inspection"},
        {"phase": "Backend Testing", "tools": ["curl", "nmap"], "description": "API endpoint testing, auth bypass, data exposure"},
    ],
    TargetType.CLOUD_SERVICE: [
        {"phase": "Provider Detection", "tools": ["nmap", "curl"], "description": "Cloud provider identification, service discovery"},
        {"phase": "Storage Audit", "tools": ["curl", "python3"], "description": "S3 bucket enumeration, storage ACL review"},
        {"phase": "IAM Analysis", "tools": ["python3"], "description": "Role enumeration, policy review, privilege escalation paths"},
    ],
    TargetType.CONTAINER: [
        {"phase": "Registry Scan", "tools": ["curl", "python3"], "description": "Container registry discovery, image listing"},
        {"phase": "Image Analysis", "tools": ["strings", "binwalk"], "description": "Layer analysis, secret scanning, vulnerability lookup"},
        {"phase": "Runtime Inspection", "tools": ["nmap", "python3"], "description": "Container breakout testing, network isolation check"},
    ],
    TargetType.FIRMWARE: [
        {"phase": "Extraction", "tools": ["binwalk"], "description": "Filesystem extraction, header analysis, entropy check"},
        {"phase": "Analysis", "tools": ["strings", "ghidra"], "description": "String search, decompilation, crypto key extraction"},
        {"phase": "Exploitation", "tools": ["python3", "ghidra"], "description": "Vulnerability discovery, exploit development"},
    ],
}


def profile_target(goal: str, target: str = "") -> TargetType:
    combined = (goal + " " + target).lower()
    scores: dict[TargetType, int] = {}
    for patterns, ttype in _TARGET_PATTERNS:
        score = sum(1 for p in patterns if p in combined)
        if score > 0:
            scores[ttype] = scores.get(ttype, 0) + score
    if not scores:
        return TargetType.UNKNOWN
    return max(scores, key=scores.get)


def get_tool_effectiveness(target_type: TargetType, tool: str) -> float:
    tool = tool.lower().split("/")[-1].split(".")[0]
    return _TOOL_EFFECTIVENESS.get(tool, {}).get(target_type, 0.3)


def get_recommended_tools(target_type: TargetType, min_score: float = 0.5) -> list[str]:
    scored = []
    for tool, scores in _TOOL_EFFECTIVENESS.items():
        score = scores.get(target_type, 0)
        if score >= min_score:
            scored.append((score, tool))
    scored.sort(reverse=True)
    return [t for _, t in scored]


def build_attack_chain(target_type: TargetType) -> list[dict]:
    return _ATTACK_CHAINS.get(target_type, _ATTACK_CHAINS[TargetType.UNKNOWN])


def get_tactical_recommendations(goal: str, target: str = "") -> dict[str, Any]:
    ttype = profile_target(goal, target)
    tools = get_recommended_tools(ttype)
    strategy = _STRATEGY_MAP.get(ttype, _STRATEGY_MAP[TargetType.UNKNOWN])
    chain = build_attack_chain(ttype)
    return {
        "target_type": ttype.value,
        "tools": tools[:8],
        "strategy": strategy,
        "attack_chain": chain,
    }


def score_complexity(goal: str) -> int:
    goal_lower = goal.lower()
    score = 30
    complexity_indicators = [
        (["exploit", "buffer overflow", "rce", "code execution", "shell"], 30),
        (["reverse", "engineering", "obfuscated", "packed", "crypto", "encryption"], 25),
        (["pivot", "lateral", "multi-hop", "tunnel", "proxy"], 20),
        (["custom", "unknown", "zero-day", "novel", "complex"], 20),
        (["web", "api", "sqli", "xss", "ssrf"], 10),
        (["privesc", "privilege escalation", "root", "admin"], 15),
    ]
    for indicators, add in complexity_indicators:
        if any(ind in goal_lower for ind in indicators):
            score += add
    return min(score, 100)
