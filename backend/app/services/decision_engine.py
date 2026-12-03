"""
LEGACY DECISION ENGINE:
Static heuristic rule evaluator. Superseded for NEXUS autonomous planning by
app.nexus.strategy_engine (StrategyEngine) and app.services.decision_engine_pro.
Kept for backward compatibility with legacy API endpoints and standalone scripts.
"""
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
    TargetType.UNKNOWN: [
        {"phase": "Reconnaissance", "tools": ["nmap", "curl"], "description": "Port scanning, service detection, and surface enumeration"},
        {"phase": "Vulnerability Analysis", "tools": ["nuclei", "searchsploit"], "description": "Identify exposed vulnerabilities and misconfigurations"},
        {"phase": "Targeted Exploitation", "tools": ["python3", "curl"], "description": "Execute targeted proof-of-concept testing"},
    ],
}


TARGET_TYPE_LABELS: dict[TargetType, str] = {
    TargetType.WEB_SERVER: "Web Server Application",
    TargetType.API: "REST / GraphQL API Service",
    TargetType.DATABASE: "Database Management System",
    TargetType.LINUX_HOST: "Linux Host Infrastructure",
    TargetType.WINDOWS_HOST: "Windows Active Directory Host",
    TargetType.NETWORK_DEVICE: "Network Router / Firewall / Switch",
    TargetType.MOBILE_APP: "Mobile Application (Android / iOS)",
    TargetType.CLOUD_SERVICE: "Cloud Infrastructure (AWS / Azure / GCP)",
    TargetType.CONTAINER: "Containerized Environment (Docker / K8s)",
    TargetType.FIRMWARE: "Embedded Firmware / IoT Binary",
    TargetType.CTF_CHALLENGE: "CTF Competition Challenge",
    TargetType.UNKNOWN: "Unclassified Target Surface",
}

_MITRE_MAPPING: dict[TargetType, list[dict]] = {
    TargetType.WEB_SERVER: [
        {"id": "T1190", "tactic": "Initial Access", "name": "Exploit Public-Facing Application", "desc": "Exploiting security weaknesses in Internet-facing web servers and software."},
        {"id": "T1595.002", "tactic": "Reconnaissance", "name": "Active Scanning: Vulnerability Scanning", "desc": "Scanning web targets for known security vulnerabilities and CVEs."},
        {"id": "T1059.006", "tactic": "Execution", "name": "Command and Scripting Interpreter: Python", "desc": "Executing exploit scripts and custom automation."},
        {"id": "T1505.003", "tactic": "Persistence", "name": "Server Software Component: Web Shell", "desc": "Planting web shells for persistent remote command execution."},
    ],
    TargetType.API: [
        {"id": "T1190", "tactic": "Initial Access", "name": "Exploit Public-Facing Application", "desc": "Targeting REST/GraphQL endpoints with auth bypass or injection."},
        {"id": "T1078", "tactic": "Defense Evasion", "name": "Valid Accounts", "desc": "Replaying or forging JWT tokens and session keys."},
        {"id": "T1552", "tactic": "Credential Access", "name": "Unsecured Credentials", "desc": "Extracting API keys and secrets from swagger docs and leaked endpoints."},
    ],
    TargetType.DATABASE: [
        {"id": "T1190", "tactic": "Initial Access", "name": "Exploit Public-Facing Application (SQLi)", "desc": "Exploiting SQL injection to bypass authentication or execute commands."},
        {"id": "T1005", "tactic": "Collection", "name": "Data from Local System", "desc": "Dumping database tables, customer records, and password hashes."},
        {"id": "T1068", "tactic": "Privilege Escalation", "name": "Exploitation for Privilege Escalation", "desc": "Abusing UDF (User Defined Functions) or xp_cmdshell for system root."},
    ],
    TargetType.LINUX_HOST: [
        {"id": "T1021.004", "tactic": "Lateral Movement", "name": "Remote Services: SSH", "desc": "Logging into remote systems via SSH using compromised credentials."},
        {"id": "T1068", "tactic": "Privilege Escalation", "name": "Exploitation for Privilege Escalation", "desc": "Exploiting kernel vulnerabilities, sudo misconfigurations, or SUID binaries."},
        {"id": "T1053.003", "tactic": "Persistence", "name": "Scheduled Task/Job: Cron", "desc": "Scheduling recurring cron jobs for persistent reverse shells."},
    ],
    TargetType.WINDOWS_HOST: [
        {"id": "T1021.002", "tactic": "Lateral Movement", "name": "Remote Services: SMB/Windows Admin Shares", "desc": "Moving across the network using SMB, PsExec, or WMI."},
        {"id": "T1003", "tactic": "Credential Access", "name": "OS Credential Dumping", "desc": "Dumping LSASS memory, SAM hive, or NTDS.dit for password hashes."},
        {"id": "T1558", "tactic": "Credential Access", "name": "Steal or Forge Kerberos Tickets", "desc": "Executing Kerberoasting, AS-REP roasting, or Silver/Golden ticket attacks."},
    ],
    TargetType.NETWORK_DEVICE: [
        {"id": "T1595.001", "tactic": "Reconnaissance", "name": "Active Scanning: Port Scanning", "desc": "Scanning network devices for SNMP, SSH, telnet, and web portals."},
        {"id": "T1078.001", "tactic": "Initial Access", "name": "Valid Accounts: Default Accounts", "desc": "Exploiting factory-default or weak administrative credentials."},
        {"id": "T1565", "tactic": "Impact", "name": "Data Manipulation: Network Traffic", "desc": "Manipulating routing tables or capturing unencrypted transit traffic."},
    ],
    TargetType.MOBILE_APP: [
        {"id": "T1407", "tactic": "Initial Access", "name": "Download New Code at Runtime", "desc": "Analyzing dynamic payload delivery and remote code execution in mobile apps."},
        {"id": "T1418", "tactic": "Discovery", "name": "Application Discovery", "desc": "Extracting hardcoded keys, API endpoints, and tokens from unpacked APK/IPA files."},
    ],
    TargetType.CLOUD_SERVICE: [
        {"id": "T1580", "tactic": "Discovery", "name": "Cloud Infrastructure Discovery", "desc": "Enumerating public S3 buckets, Azure blobs, and cloud assets."},
        {"id": "T1078.004", "tactic": "Initial Access", "name": "Valid Accounts: Cloud Accounts", "desc": "Exploiting compromised cloud IAM access keys and roles."},
        {"id": "T1098.001", "tactic": "Persistence", "name": "Account Manipulation: Additional Cloud Credentials", "desc": "Creating rogue access keys or escalating IAM role privileges."},
    ],
    TargetType.CONTAINER: [
        {"id": "T1613", "tactic": "Discovery", "name": "Container and Resource Discovery", "desc": "Interrogating container registries, Docker daemon, and Kubernetes APIs."},
        {"id": "T1611", "tactic": "Privilege Escalation", "name": "Escape to Host", "desc": "Breaking out of container boundaries into the underlying host OS."},
    ],
    TargetType.FIRMWARE: [
        {"id": "T1542.001", "tactic": "Persistence", "name": "Pre-OS Boot: System Firmware", "desc": "Analyzing firmware images, bootloaders, and RTOS vulnerabilities."},
        {"id": "T1552.001", "tactic": "Credential Access", "name": "Unsecured Credentials: Hardcoded Credentials", "desc": "Extracting hardcoded crypto keys and root passwords from binary firmware dumps."},
    ],
    TargetType.CTF_CHALLENGE: [
        {"id": "T1190", "tactic": "Initial Access", "name": "Exploit Public-Facing Application", "desc": "Solving challenge vulnerabilities to capture target flags."},
        {"id": "T1059", "tactic": "Execution", "name": "Command and Scripting Interpreter", "desc": "Developing custom Python solvers, ROP chains, and exploit harnesses."},
    ],
    TargetType.UNKNOWN: [
        {"id": "T1595", "tactic": "Reconnaissance", "name": "Active Scanning", "desc": "Broad network and service reconnaissance to identify target architecture."},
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
    return _ATTACK_CHAINS.get(target_type, _ATTACK_CHAINS.get(TargetType.UNKNOWN, []))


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


def get_risk_level(complexity_score: int, target_type: TargetType) -> dict:
    if complexity_score >= 75:
        level = "CRITICAL"
        color = "red"
        impact = "High likelihood of root compromise, remote code execution, or complete domain takeover."
    elif complexity_score >= 55:
        level = "HIGH"
        color = "orange"
        impact = "Elevated risk of lateral movement, privileged credential exposure, or service hijacking."
    elif complexity_score >= 35:
        level = "MEDIUM"
        color = "yellow"
        impact = "Moderate risk of service enumeration, content discovery, or sensitive parameter leakage."
    else:
        level = "LOW"
        color = "green"
        impact = "Low immediate exploit risk; standard baseline discovery and posture auditing recommended."
    return {
        "level": level,
        "color": color,
        "score": complexity_score,
        "impact": impact,
    }


def get_tactical_recommendations(goal: str, target: str = "") -> dict[str, Any]:
    ttype = profile_target(goal, target)
    tools = get_recommended_tools(ttype)
    strategy = _STRATEGY_MAP.get(ttype, _STRATEGY_MAP[TargetType.UNKNOWN])
    chain = build_attack_chain(ttype)
    complexity = score_complexity(goal)
    risk = get_risk_level(complexity, ttype)
    mitre = _MITRE_MAPPING.get(ttype, _MITRE_MAPPING[TargetType.UNKNOWN])
    tool_details = [
        {"name": t, "effectiveness": int(get_tool_effectiveness(ttype, t) * 100)}
        for t in tools[:8]
    ]
    return {
        "target_type": ttype.value,
        "target_type_label": TARGET_TYPE_LABELS.get(ttype, ttype.value),
        "target": target,
        "goal": goal,
        "tools": tools[:8],
        "tool_details": tool_details,
        "strategy": strategy,
        "attack_chain": chain,
        "complexity_score": complexity,
        "risk_level": risk,
        "mitre_techniques": mitre,
    }


def get_decision_engine_status() -> dict[str, Any]:
    from app.services.decision_engine_pro import TECHNOLOGY_SIGNATURES, TOOL_PARAMETER_MAP, AttackChainBuilder
    return {
        "status": "operational",
        "engine_version": "2.4.0-enterprise",
        "heuristics_active": True,
        "pro_engine_active": True,
        "signatures_count": len(TECHNOLOGY_SIGNATURES),
        "target_types_count": len(TargetType),
        "target_types": [t.value for t in TargetType],
        "parameter_presets_count": len(TOOL_PARAMETER_MAP),
        "attack_chains_count": len(AttackChainBuilder.CHAINS),
        "mitre_techniques_mapped": sum(len(v) for v in _MITRE_MAPPING.values()),
    }


def generate_decision_report(profile: dict, format: str = "markdown") -> Any:
    if format == "json":
        return profile

    target = profile.get("target") or "Unspecified Target"
    goal = profile.get("goal") or "General Tactical Assessment"
    target_type = profile.get("target_type") or "unknown"
    target_type_label = profile.get("target_type_label") or target_type.replace("_", " ").title()
    complexity = profile.get("complexity_score", 50)
    risk = profile.get("risk_level", {})
    risk_level = risk.get("level", "MEDIUM") if isinstance(risk, dict) else str(risk)
    strategy = profile.get("strategy") or "Reconnaissance → Enumeration → Exploitation"
    tools = profile.get("tools") or []
    tool_details = profile.get("tool_details") or []
    attack_chain = profile.get("attack_chain") or []
    mitre = profile.get("mitre_techniques") or []
    detected_tech = profile.get("detected_technologies") or []

    lines = [
        f"# AI Decision Engine: Strategic Assessment & Attack Playbook",
        f"",
        f"**Generated**: Automated Strategic Decision System (v2.4 Enterprise)",
        f"**Target Host / Surface**: `{target}`",
        f"**Operational Goal**: `{goal}`",
        f"**Classification**: **{target_type_label}** (`{target_type}`)",
        f"**Complexity Score**: `{complexity}/100`",
        f"**Risk Level**: **{risk_level}**",
        f"**Strategic Doctrine**: {strategy}",
        f"",
        f"---",
        f"",
        f"## 🎯 Strategic Summary & Risk Profile",
        f"- **Primary Architecture**: {target_type_label}",
        f"- **Complexity Rating**: {complexity}/100",
        f"- **Assessed Risk Level**: {risk_level}",
    ]
    if isinstance(risk, dict) and risk.get("impact"):
        lines.append(f"- **Impact Assessment**: {risk.get('impact')}")

    if detected_tech:
        lines.extend([
            f"",
            f"## 🔍 Detected Technologies & Stack Signatures",
            f"| Technology | Category |",
            f"| :--- | :--- |",
        ])
        for tech in detected_tech:
            lines.append(f"| **{tech.get('name', 'Unknown')}** | `{tech.get('category', 'general')}` |")

    if mitre:
        lines.extend([
            f"",
            f"## 🛡️ MITRE ATT&CK Matrix Mapping",
            f"| Technique ID | Tactic | Name | Operational Context |",
            f"| :--- | :--- | :--- | :--- |",
        ])
        for m in mitre:
            lines.append(f"| **{m.get('id', '')}** | `{m.get('tactic', '')}` | {m.get('name', '')} | {m.get('desc', '')} |")

    if tool_details or tools:
        lines.extend([
            f"",
            f"## 🧰 Tactical Toolset & Effectiveness Scores",
            f"| Tool | Effectiveness | Primary Application |",
            f"| :--- | :--- | :--- |",
        ])
        if tool_details:
            for td in tool_details:
                eff = td.get("effectiveness", 70)
                name = td.get("name", "")
                lines.append(f"| `{name}` | **{eff}%** | Automated testing & exploitation |")
        else:
            for t in tools:
                lines.append(f"| `{t}` | **75%** | Automated testing & exploitation |")

    if attack_chain:
        lines.extend([
            f"",
            f"## ⚔️ Tactical Attack Chain & Execution Methodology",
            f"| Step | Phase | Recommended Tool | Step Rationale |",
            f"| :---: | :--- | :--- | :--- |",
        ])
        for idx, step in enumerate(attack_chain, 1):
            phase = step.get("phase", f"Phase {idx}")
            tool = step.get("tool") or (step.get("tools", ["curl"])[0] if isinstance(step.get("tools"), list) else "nmap")
            desc = step.get("description", "Execute phase methodology")
            lines.append(f"| {idx} | **{phase}** | `{tool}` | {desc} |")

    lines.extend([
        f"",
        f"---",
        f"*Report generated by CyberAI Decision Engine. For authorized operational and defensive validation only.*"
    ])

    return "\n".join(lines)
