from enum import Enum
from typing import Dict, List, Any, Optional

class TargetType(Enum):
    WEB_APPLICATION = "web_application"
    NETWORK_HOST = "network_host"
    API_ENDPOINT = "api_endpoint"
    CLOUD_SERVICE = "cloud_service"
    MOBILE_APP = "mobile_app"
    BINARY_FILE = "binary_file"
    OSINT = "osint"
    UNKNOWN = "unknown"

class TechnologyStack(Enum):
    APACHE = "apache"
    NGINX = "nginx"
    IIS = "iis"
    NODEJS = "nodejs"
    PHP = "php"
    PYTHON = "python"
    JAVA = "java"
    DOTNET = "dotnet"
    WORDPRESS = "wordpress"
    DRUPAL = "drupal"
    JOOMLA = "joomla"
    REACT = "react"
    ANGULAR = "angular"
    VUE = "vue"
    UNKNOWN = "unknown"

TOOL_EFFECTIVENESS = {
    TargetType.WEB_APPLICATION.value: {
        "nmap": 0.8, "gobuster": 0.9, "nuclei": 0.95, "nikto": 0.85, "sqlmap": 0.9,
        "ffuf": 0.9, "katana": 0.88, "httpx": 0.85, "wpscan": 0.95, "jaeles": 0.92, "dalfox": 0.93
    },
    TargetType.NETWORK_HOST.value: {
        "nmap": 0.95, "masscan": 0.92, "rustscan": 0.9, "autorecon": 0.95,
        "enum4linux-ng": 0.88, "smbmap": 0.85, "responder": 0.88, "hydra": 0.8,
        "backend/app/skills/router-vulnerability-auditing/scripts/router_recon.py": 0.95, 
        "backend/app/skills/router-vulnerability-auditing/scripts/web_audit.py": 0.9, 
        "backend/app/skills/router-vulnerability-auditing/scripts/exploit_matcher.py": 0.92, 
        "backend/app/skills/router-vulnerability-auditing/scripts/protocol_fuzzer.py": 0.85
    },
    TargetType.API_ENDPOINT.value: {
        "nuclei": 0.9, "ffuf": 0.85, "arjun": 0.95, "paramspider": 0.88, "httpx": 0.9, "x8": 0.92
    },
    TargetType.BINARY_FILE.value: {
        "ghidra": 0.95, "radare2": 0.9, "gdb-peda": 0.92, "angr": 0.88, "pwntools": 0.9, "ropper": 0.88
    },
    TargetType.OSINT.value: {
        "sherlock": 0.95, "theHarvester": 0.92, "subfinder": 0.9, "whois": 0.88, "wafw00f": 0.85, "browser_observe": 0.9
    }
}

ATTACK_PATTERNS = {
    "web_reconnaissance": [
        {"tool": "nmap", "priority": 1, "params": {"scan_type": "-sV -sC", "ports": "80,443,8080,8443"}},
        {"tool": "httpx", "priority": 2, "params": {"probe": True, "tech_detect": True}},
        {"tool": "katana", "priority": 3, "params": {"depth": 3, "js_crawl": True}},
        {"tool": "nuclei", "priority": 4, "params": {"severity": "critical,high", "tags": "tech"}},
        {"tool": "gobuster", "priority": 5, "params": {"mode": "dir", "extensions": "php,html,js,txt"}}
    ],
    "network_discovery": [
        {"tool": "rustscan", "priority": 1, "params": {"ulimit": 5000, "scripts": True}},
        {"tool": "nmap", "priority": 2, "params": {"scan_type": "-sV -sC", "aggressive": True}},
        {"tool": "enum4linux-ng", "priority": 3, "params": {"shares": True, "users": True}}
    ],
    "vulnerability_assessment": [
        {"tool": "nuclei", "priority": 1, "params": {"severity": "critical,high,medium", "update": True}},
        {"tool": "nikto", "priority": 2, "params": {"comprehensive": True}},
        {"tool": "sqlmap", "priority": 3, "params": {"crawl": 2, "batch": True}}
    ],
    "router_audit": [
        {"tool": "backend/app/skills/router-vulnerability-auditing/scripts/router_recon.py", "priority": 1, "params": {}},
        {"tool": "backend/app/skills/router-vulnerability-auditing/scripts/web_audit.py", "priority": 2, "params": {}},
        {"tool": "backend/app/skills/router-vulnerability-auditing/scripts/exploit_matcher.py", "priority": 3, "params": {}},
        {"tool": "backend/app/skills/router-vulnerability-auditing/scripts/protocol_fuzzer.py", "priority": 4, "params": {}}
    ]
}

TECHNOLOGY_SIGNATURES = {
    "headers": {
        TechnologyStack.APACHE.value: ["Apache", "apache"],
        TechnologyStack.NGINX.value: ["nginx", "Nginx"],
        TechnologyStack.PHP.value: ["PHP", "X-Powered-By: PHP"],
        TechnologyStack.NODEJS.value: ["Express", "X-Powered-By: Express"]
    },
    "content": {
        TechnologyStack.WORDPRESS.value: ["wp-content", "wp-includes", "WordPress"],
        TechnologyStack.REACT.value: ["React", "react", "__REACT_DEVTOOLS"]
    }
}

_STRATEGY_MAP: dict[str, str] = {
    "web_application": "Recon → Tech detection → Directory enum → Vuln scan → Exploit",
    "network_host": "Port scan → Service enum → OS detect → Credential attack → Privesc",
    "api_endpoint": "Discovery → Schema analysis → Auth testing → Fuzzing → Exploit",
    "binary_file": "Identify → Extract strings → Decompile → Analyze → Exploit",
    "cloud_service": "Provider detect → Service enum → IAM analysis → Storage audit → Privesc",
    "mobile_app": "Static analysis → Dynamic analysis → API intercept → Storage inspection",
    "osint": "Entity identification → Social handle & username correlation → Search engine & public footprinting → Intelligence dossier",
    "unknown": "Recon → Enumeration → Discovery → Exploitation → Reporting",
}

_ATTACK_CHAINS: dict[str, list[dict]] = {
    "web_application": [
        {"phase": "Reconnaissance", "tools": ["nmap", "whatweb", "curl"], "description": "Identify open ports, web server tech, and response headers"},
        {"phase": "Content Discovery", "tools": ["gobuster", "ffuf"], "description": "Directory and file brute-forcing to find hidden endpoints"},
        {"phase": "Vulnerability Scanning", "tools": ["nuclei", "nikto"], "description": "Automated vulnerability detection for known CVEs"},
        {"phase": "Deep Exploitation", "tools": ["sqlmap", "metasploit", "python3"], "description": "Targeted exploitation of identified vulnerabilities"},
        {"phase": "Post-Exploitation", "tools": ["python3", "curl"], "description": "Data extraction, persistence, and lateral movement"},
    ],
    "network_host": [
        {"phase": "Reconnaissance", "tools": ["nmap"], "description": "Port scan, OS detection, service version enumeration"},
        {"phase": "Credential Attack", "tools": ["hydra", "sshpass"], "description": "Brute-force SSH, FTP, or other services"},
        {"phase": "Privilege Escalation", "tools": ["python3", "searchsploit"], "description": "Kernel exploit, sudo abuse, SUID enumeration"},
        {"phase": "Persistence", "tools": ["python3", "sshpass"], "description": "Backdoor installation, key injection, cron job"},
    ],
    "binary_file": [
        {"phase": "Identification", "tools": ["file", "strings"], "description": "File type identification, string extraction"},
        {"phase": "Static Analysis", "tools": ["objdump", "ghidra", "radare2"], "description": "Disassembly, decompilation, control flow analysis"},
        {"phase": "Dynamic Analysis", "tools": ["gdb", "python3"], "description": "Runtime analysis, debug, fuzzing"},
        {"phase": "Exploitation", "tools": ["python3"], "description": "Exploit development, payload generation"},
    ],
    "api_endpoint": [
        {"phase": "Discovery", "tools": ["curl", "nmap"], "description": "Endpoint discovery, method enumeration"},
        {"phase": "Schema Analysis", "tools": ["curl", "python3"], "description": "Parameter analysis, response structure, auth detection"},
        {"phase": "Auth Testing", "tools": ["curl", "python3"], "description": "JWT analysis, token manipulation, OAuth testing"},
        {"phase": "Fuzzing", "tools": ["ffuf", "python3"], "description": "Parameter fuzzing, injection testing"},
    ],
    "osint": [
        {"phase": "Entity Identification", "tools": ["whois", "dig"], "description": "Identify target entity names, domains, or infrastructure"},
        {"phase": "Social & Handle Correlation", "tools": ["sherlock"], "description": "Hunt down target social media accounts across 400+ platforms"},
        {"phase": "Public Search Harvesting", "tools": ["theHarvester", "subfinder"], "description": "Harvest emails, subdomains, and search engine results"},
        {"phase": "Active Web Observation", "tools": ["browser_observe"], "description": "Render dynamic web profiles and extract DOM metadata"},
    ],
}


def get_tactical_recommendations(goal: str, target: str = "") -> dict[str, Any]:
    goal_lower = (goal + " " + target).lower()
    scores: dict[str, int] = {}
    type_patterns = {
        "web_application": ["web", "http", "https", "apache", "nginx", "wordpress", "php", "html"],
        "network_host": ["ssh", "smb", "rdp", "linux", "windows", "host", "server", "nfs"],
        "api_endpoint": ["api", "rest", "graphql", "endpoint", "swagger"],
        "binary_file": ["binary", "elf", "pe", "exe", "dll", "reverse", "exploit", "overflow", "shellcode"],
        "cloud_service": ["aws", "azure", "gcp", "cloud", "s3", "lambda"],
        "mobile_app": ["android", "ios", "apk", "ipa", "mobile"],
        "osint": ["osint", "whois", "find", "search", "person", "someone", "somwane", "social", "profile", "username", "email", "dossier", "footprint", "identity", "sherlock", "theharvester", "algeria", "algerai"],
    }
    for ttype, patterns in type_patterns.items():
        score = sum(1 for p in patterns if p in goal_lower)
        if score > 0:
            scores[ttype] = score
    if not scores:
        detected = "unknown"
    else:
        detected = max(scores, key=scores.get)

    tool_map = TOOL_EFFECTIVENESS.get(detected, {})
    tools = sorted(tool_map, key=tool_map.get, reverse=True)[:8]
    strategy = _STRATEGY_MAP.get(detected, _STRATEGY_MAP["unknown"])
    chain = _ATTACK_CHAINS.get(detected, _ATTACK_CHAINS.get("network_host", []))
    return {
        "target_type": detected,
        "tools": tools,
        "strategy": strategy,
        "attack_chain": chain,
    }


def score_complexity(goal: str) -> int:
    goal_lower = goal.lower()
    score = 30
    indicators = [
        (["exploit", "buffer overflow", "rce", "code execution", "shell"], 30),
        (["reverse", "engineering", "obfuscated", "packed", "crypto", "encryption"], 25),
        (["pivot", "lateral", "multi-hop", "tunnel", "proxy"], 20),
        (["custom", "unknown", "zero-day", "novel", "complex"], 20),
        (["web", "api", "sqli", "xss", "ssrf"], 10),
        (["privesc", "privilege escalation", "root", "admin"], 15),
    ]
    for keywords, add in indicators:
        if any(kw in goal_lower for kw in keywords):
            score += add
    return min(score, 100)
