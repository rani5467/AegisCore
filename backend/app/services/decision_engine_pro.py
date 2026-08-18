import re
import json
import logging
from typing import Any

_logger = logging.getLogger(__name__)

TECHNOLOGY_SIGNATURES: list[dict] = [
    {"name": "Apache", "patterns": ["apache", "server: apache"], "category": "web_server"},
    {"name": "Nginx", "patterns": ["nginx", "server: nginx"], "category": "web_server"},
    {"name": "IIS", "patterns": ["iis", "server: microsoft-iis", "microsoft-iis"], "category": "web_server"},
    {"name": "Tomcat", "patterns": ["tomcat", "apache-tomcat"], "category": "web_server"},
    {"name": "WordPress", "patterns": ["wordpress", "wp-content", "wp-includes"], "category": "cms"},
    {"name": "Joomla", "patterns": ["joomla", "com_content"], "category": "cms"},
    {"name": "Drupal", "patterns": ["drupal", "sites/default"], "category": "cms"},
    {"name": "MySQL", "patterns": ["mysql", "maria", "sql_error"], "category": "database"},
    {"name": "PostgreSQL", "patterns": ["postgresql", "psql", "postgres"], "category": "database"},
    {"name": "MongoDB", "patterns": ["mongodb", "mongo"], "category": "database"},
    {"name": "Redis", "patterns": ["redis"], "category": "database"},
    {"name": "PHP", "patterns": ["php", "php/", "x-powered-by: php"], "category": "language"},
    {"name": "Python", "patterns": ["python", "wsgi", "django", "flask"], "category": "language"},
    {"name": "Ruby", "patterns": ["ruby", "rails", "rack"], "category": "language"},
    {"name": "Node.js", "patterns": ["node", "express", "node.js"], "category": "language"},
    {"name": "Java", "patterns": ["java", "jsp", "servlet", "spring"], "category": "language"},
    {"name": "Cloudflare", "patterns": ["cloudflare", "cf-ray"], "category": "waf"},
    {"name": "AWS", "patterns": ["aws", "amazon", "ec2", "s3", "cloudfront", "aws/"], "category": "cloud"},
    {"name": "Azure", "patterns": ["azure", "microsoft azure"], "category": "cloud"},
    {"name": "GCP", "patterns": ["gcp", "google cloud", "compute.googleapis"], "category": "cloud"},
    {"name": "Docker", "patterns": ["docker", "container", "registry: docker"], "category": "container"},
    {"name": "Kubernetes", "patterns": ["kubernetes", "k8s", "kube"], "category": "container"},
    {"name": "SMB", "patterns": ["smb", "445", "microsoft-ds"], "category": "windows"},
    {"name": "Kerberos", "patterns": ["kerberos", "krb5", "88/tcp"], "category": "windows"},
    {"name": "RDP", "patterns": ["rdp", "ms-rdp", "3389"], "category": "windows"},
    {"name": "SSH", "patterns": ["ssh", "22/tcp", "openssh"], "category": "service"},
    {"name": "FTP", "patterns": ["ftp", "21/tcp"], "category": "service"},
    {"name": "GraphQL", "patterns": ["graphql", "graphiql", "gql"], "category": "api"},
    {"name": "REST API", "patterns": ["rest", "api", "json", "swagger", "openapi"], "category": "api"},
]

TOOL_PARAMETER_MAP: dict[str, dict[str, Any]] = {
    "nmap": {
        "default": "-sV -sC -O",
        "web_server": "-sV -sC -p 80,443,8080,8443",
        "network": "-sV -sC -T4 -p-",
        "quick": "-sn",
        "stealth": "-sS -sV -T2",
    },
    "gobuster": {
        "default": "dir -u <target> -w /usr/share/wordlists/dirb/common.txt -t 50",
        "web_server": "dir -u <target> -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -t 50 -x php,html,txt",
        "api": "dir -u <target> -w /usr/share/wordlists/dirb/common.txt -t 30 -x json,xml",
        "ctf": "dir -u <target> -w /usr/share/wordlists/dirb/common.txt -t 30 -x php,html,txt,zip,bak",
    },
    "ffuf": {
        "default": "-u <target>/FUZZ -w /usr/share/wordlists/dirb/common.txt -t 50",
        "web_server": "-u <target>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -t 50 -recursion",
        "api": "-u <target>/api/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api.txt -t 30",
        "ctf": "-u <target>/FUZZ -w /usr/share/wordlists/dirb/common.txt -t 40 -e .php,.txt,.html,.bak",
    },
    "nuclei": {
        "default": "-u <target> -t ~/nuclei-templates/ -severity low,medium,high,critical",
        "web_server": "-u <target> -t ~/nuclei-templates/ -severity medium,high,critical -as",
        "cloud": "-u <target> -t ~/nuclei-templates/cloud/ -severity medium,high",
        "network": "-u <target> -t ~/nuclei-templates/network/ -severity medium,high,critical",
    },
    "sqlmap": {
        "default": "-u <target> --batch --random-agent",
        "web_server": "-u <target> --batch --random-agent --level 3 --risk 2",
        "database": "-u <target> --batch --random-agent --level 5 --risk 3 --dbms=<db>",
        "ctf": "-u <target> --batch --random-agent --level 3 --risk 2 --tamper=space2comment",
    },
    "hydra": {
        "default": "-l admin -P /usr/share/wordlists/rockyou.txt <target> <service>",
        "ssh": "-l root -P /usr/share/wordlists/rockyou.txt ssh://<target> -t 4",
        "ftp": "-l admin -P /usr/share/wordlists/rockyou.txt ftp://<target> -t 4",
        "smb": "-l Administrator -P /usr/share/wordlists/rockyou.txt smb://<target>",
    },
    "nikto": {
        "default": "-h <target> -ssl -Format html",
        "web_server": "-h <target> -ssl -Tuning 123456789 -Format html -o /tmp/nikto.html",
    },
    "wpscan": {
        "default": "--url <target> --enumerate vp,vt,u",
        "web_server": "--url <target> --enumerate vp,vt,u --plugins-detection aggressive --api-token <token>",
    },
    "enum4linux": {
        "default": "-a <target>",
        "windows": "-a -u <user> -p <pass> <target>",
    },
    "netexec": {
        "default": "smb <target> -u '' -p '' --shares",
        "windows": "smb <target> -u <user> -p <pass> --shares --users --groups",
    },
    "searchsploit": {
        "default": "<service>",
        "web_server": "<software> <version>",
    },
    "metasploit": {
        "default": "use <module>; set RHOSTS <target>; run",
        "windows": "use exploit/windows/smb/ms17_010_eternalblue; set RHOSTS <target>; run",
        "linux": "use exploit/linux/samba/is_known_pipename; set RHOSTS <target>; run",
    },
    "whatweb": {
        "default": "<target> --aggression 3",
        "web_server": "<target> --aggression 3 --log-json /tmp/whatweb.json",
    },
    "katana": {
        "default": "-u <target> -d 2 -jc -kf -o /tmp/katana.txt",
        "web_server": "-u <target> -d 3 -jc -kf -o /tmp/katana.txt -aff",
    },
}

class TechnologyDetector:
    def detect(self, text: str) -> list[dict]:
        found = []
        text_lower = text.lower()
        for sig in TECHNOLOGY_SIGNATURES:
            for pattern in sig["patterns"]:
                if pattern in text_lower:
                    found.append({"name": sig["name"], "category": sig["category"]})
                    break
        seen = set()
        unique = []
        for f in found:
            if f["name"] not in seen:
                seen.add(f["name"])
                unique.append(f)
        return unique

    def list_signatures(self) -> list[dict]:
        return TECHNOLOGY_SIGNATURES

class ParameterOptimizer:
    def optimize(self, tool: str, target_type: str = "default", extra_context: str = "") -> str:
        tool = tool.lower().split("/")[-1].split(".")[0]
        params = TOOL_PARAMETER_MAP.get(tool)
        if not params:
            return self._generate_default(tool, target_type)
        return params.get(target_type, params.get("default", self._generate_default(tool, target_type)))

    def _generate_default(self, tool: str, target_type: str) -> str:
        return f"<target>  # standard {tool} usage for {target_type}"

    def list_params(self) -> dict[str, list[str]]:
        return {k: list(v.keys()) for k, v in TOOL_PARAMETER_MAP.items()}


class AttackStep:
    def __init__(self, phase: str, tool: str, description: str, depends_on: list[str] = None, probability: float = 0.7):
        self.phase = phase
        self.tool = tool
        self.description = description
        self.depends_on = depends_on or []
        self.probability = probability

    def to_dict(self) -> dict:
        return {
            "phase": self.phase,
            "tool": self.tool,
            "description": self.description,
            "depends_on": self.depends_on,
            "probability": self.probability,
        }


class AttackChainBuilder:
    CHAINS: dict[str, list[dict]] = {
        "web_server": [
            {"phase": "Reconnaissance", "tool": "nmap", "description": "Port scan and service detection on web ports", "depends_on": [], "probability": 0.95},
            {"phase": "Tech Detection", "tool": "whatweb", "description": "Identify web server, CMS, frameworks, and versions", "depends_on": [], "probability": 0.9},
            {"phase": "Content Discovery", "tool": "gobuster", "description": "Directory and file brute-force for hidden endpoints", "depends_on": ["Reconnaissance"], "probability": 0.8},
            {"phase": "Vulnerability Scan", "tool": "nuclei", "description": "Automated detection of CVEs and misconfigurations", "depends_on": ["Tech Detection"], "probability": 0.75},
            {"phase": "Deep Inspection", "tool": "nikto", "description": "Comprehensive web server scan for known issues", "depends_on": ["Content Discovery"], "probability": 0.65},
            {"phase": "SQL Injection", "tool": "sqlmap", "description": "Test identified endpoints for SQL injection", "depends_on": ["Content Discovery", "Vulnerability Scan"], "probability": 0.5},
        ],
        "api": [
            {"phase": "Endpoint Discovery", "tool": "curl", "description": "Initial probing for API endpoints and documentation", "depends_on": [], "probability": 0.9},
            {"phase": "Spider Crawl", "tool": "katana", "description": "Crawl the API surface for hidden endpoints and parameters", "depends_on": ["Endpoint Discovery"], "probability": 0.8},
            {"phase": "Auth Testing", "tool": "curl", "description": "Test authentication mechanisms, token handling, and bypasses", "depends_on": ["Endpoint Discovery"], "probability": 0.7},
            {"phase": "Parameter Fuzzing", "tool": "ffuf", "description": "Fuzz API parameters for injection and logic flaws", "depends_on": ["Spider Crawl"], "probability": 0.65},
            {"phase": "GraphQL Scan", "tool": "python3", "description": "GraphQL introspection and query analysis", "depends_on": ["Endpoint Discovery"], "probability": 0.6},
        ],
        "windows_host": [
            {"phase": "Port Scan", "tool": "nmap", "description": "Enumerate open Windows ports (SMB, RDP, Kerberos, LDAP)", "depends_on": [], "probability": 0.95},
            {"phase": "SMB Enumeration", "tool": "enum4linux", "description": "Enumerate SMB shares, users, and OS info", "depends_on": ["Port Scan"], "probability": 0.85},
            {"phase": "SMB Scan", "tool": "netexec", "description": "Comprehensive SMB enumeration and vulnerability checking", "depends_on": ["SMB Enumeration"], "probability": 0.8},
            {"phase": "Credential Attack", "tool": "hydra", "description": "Brute-force SMB/RDP credentials", "depends_on": ["SMB Enumeration"], "probability": 0.5},
            {"phase": "Vulnerability Exploit", "tool": "metasploit", "description": "Exploit known Windows/SMB vulnerabilities", "depends_on": ["SMB Scan"], "probability": 0.4},
        ],
        "linux_host": [
            {"phase": "Port Scan", "tool": "nmap", "description": "Full port scan for open services", "depends_on": [], "probability": 0.95},
            {"phase": "Service Enumeration", "tool": "nmap", "description": "Service version detection on open ports", "depends_on": ["Port Scan"], "probability": 0.85},
            {"phase": "Vulnerability Scan", "tool": "nuclei", "description": "Network vulnerability scanning", "depends_on": ["Service Enumeration"], "probability": 0.7},
            {"phase": "Credential Attack", "tool": "hydra", "description": "Brute-force SSH, FTP, or other services", "depends_on": ["Service Enumeration"], "probability": 0.5},
            {"phase": "Exploit Search", "tool": "searchsploit", "description": "Search for known exploits matching detected services", "depends_on": ["Service Enumeration"], "probability": 0.6},
        ],
        "ctf_challenge": [
            {"phase": "Challenge Analysis", "tool": "file", "description": "Identify file type and format of challenge", "depends_on": [], "probability": 0.95},
            {"phase": "String Extraction", "tool": "strings", "description": "Extract embedded strings and clues from binary", "depends_on": ["Challenge Analysis"], "probability": 0.85},
            {"phase": "Reverse Engineering", "tool": "ghidra", "description": "Decompile binary for logic analysis", "depends_on": ["String Extraction"], "probability": 0.6},
            {"phase": "Network Recon", "tool": "nmap", "description": "Port scan target if remote CTF challenge", "depends_on": [], "probability": 0.8},
            {"phase": "Web Probe", "tool": "curl", "description": "Probe web challenge endpoints", "depends_on": ["Network Recon"], "probability": 0.7},
        ],
        "cloud_service": [
            {"phase": "Provider Detection", "tool": "curl", "description": "Detect cloud provider from headers and IP", "depends_on": [], "probability": 0.9},
            {"phase": "Subdomain Enum", "tool": "subfinder", "description": "Enumerate subdomains to discover cloud assets", "depends_on": ["Provider Detection"], "probability": 0.75},
            {"phase": "Vulnerability Scan", "tool": "nuclei", "description": "Cloud-specific template scan (S3, IAM, etc)", "depends_on": ["Subdomain Enum"], "probability": 0.6},
        ],
        "container": [
            {"phase": "Port Scan", "tool": "nmap", "description": "Scan for container registry and orchestration ports", "depends_on": [], "probability": 0.9},
            {"phase": "Registry Enum", "tool": "curl", "description": "Enumerate container registries for images", "depends_on": ["Port Scan"], "probability": 0.7},
            {"phase": "K8s Probe", "tool": "curl", "description": "Probe Kubernetes API endpoints", "depends_on": ["Port Scan"], "probability": 0.65},
        ],
    }

    def build(self, target_type: str) -> list[dict]:
        steps = self.CHAINS.get(target_type, self.CHAINS.get("web_server", []))
        result = []
        cumulative = 1.0
        for step in steps:
            cumulative *= step["probability"]
            result.append({
                "phase": step["phase"],
                "tool": step["tool"],
                "description": step["description"],
                "depends_on": step["depends_on"],
                "step_probability": round(step["probability"], 2),
                "cumulative_probability": round(cumulative, 2),
            })
        return result

    def list_chains(self) -> dict[str, list[str]]:
        return {k: [s["phase"] for s in v] for k, v in self.CHAINS.items()}


class ScanProfileBuilder:
    def build(self, scan_output: str, target: str = "") -> dict:
        techs = TechnologyDetector().detect(scan_output)
        categories = [t["category"] for t in techs]
        type_scores = {
            "web_server": 0,
            "api": 0,
            "database": 0,
            "linux_host": 0,
            "windows_host": 0,
            "cloud_service": 0,
            "container": 0,
            "ctf_challenge": 0,
        }
        for cat in categories:
            if cat in ("web_server", "cms"):
                type_scores["web_server"] += 2
            if cat in ("api",):
                type_scores["api"] += 2
            if cat in ("database",):
                type_scores["database"] += 3
            if cat in ("cloud",):
                type_scores["cloud_service"] += 3
            if cat in ("container",):
                type_scores["container"] += 3
            if cat in ("windows",):
                type_scores["windows_host"] += 3
            if cat in ("service",):
                type_scores["linux_host"] += 1
                type_scores["windows_host"] += 1

        output_lower = scan_output.lower()
        if "80/tcp" in output_lower or "443/tcp" in output_lower or "http" in output_lower:
            type_scores["web_server"] += 2
        if "445/tcp" in output_lower or "smb" in output_lower:
            type_scores["windows_host"] += 2
        if "22/tcp" in output_lower or "ssh" in output_lower:
            type_scores["linux_host"] += 1
        if "2375" in output_lower or "2376" in output_lower or "docker" in output_lower:
            type_scores["container"] += 2
        if "443/tcp" in output_lower and ("aws" in output_lower or "cloud" in output_lower):
            type_scores["cloud_service"] += 2

        sorted_types = sorted(type_scores.items(), key=lambda x: -x[1])
        top_type = sorted_types[0][0] if sorted_types[0][1] > 0 else "unknown"
        return {
            "target": target or "unknown",
            "detected_technologies": techs,
            "classified_type": top_type,
            "type_scores": type_scores,
            "technology_count": len(techs),
        }


_chain_builder = AttackChainBuilder()
_tech_detector = TechnologyDetector()
_param_optimizer = ParameterOptimizer()
_profile_builder = ScanProfileBuilder()


def detect_technologies(text: str) -> str:
    return json.dumps(_tech_detector.detect(text), indent=2)


def list_technology_signatures() -> str:
    return json.dumps(_tech_detector.list_signatures(), indent=2)


def optimize_parameters(tool: str, target_type: str = "default", extra_context: str = "") -> str:
    return _param_optimizer.optimize(tool, target_type, extra_context)


def list_parameter_presets() -> str:
    return json.dumps(_param_optimizer.list_params(), indent=2)


def build_attack_chain(target_type: str) -> str:
    return json.dumps(_chain_builder.build(target_type), indent=2)


def list_attack_chains() -> str:
    return json.dumps(_chain_builder.list_chains(), indent=2)


def build_profile_from_scan(scan_output: str, target: str = "") -> str:
    return json.dumps(_profile_builder.build(scan_output, target), indent=2)


def available_target_types() -> str:
    return json.dumps({
        "types": list(_chain_builder.CHAINS.keys()),
        "type_labels": {
            "web_server": "Web Server",
            "api": "API Service",
            "windows_host": "Windows Host",
            "linux_host": "Linux Host",
            "ctf_challenge": "CTF Challenge",
            "cloud_service": "Cloud Service",
            "container": "Container / K8s",
        }
    }, indent=2)
