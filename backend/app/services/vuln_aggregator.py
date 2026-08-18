import json
import re
import hashlib
from datetime import datetime, timezone
from typing import Optional

FINDING_SEVERITIES = ["critical", "high", "medium", "low", "info"]

VULNERABILITY_PATTERNS = {
    "sql_injection": {
        "keywords": ["sql", "sqli", "sqlmap", "mysql", "postgres", "sqlite", "injection"],
        "severity": "critical",
    },
    "xss": {
        "keywords": ["xss", "cross-site", "cross site", "dalfox", "xsser"],
        "severity": "high",
    },
    "rce": {
        "keywords": ["rce", "remote code", "command injection", "code exec", "metasploit", "shell"],
        "severity": "critical",
    },
    "file_upload": {
        "keywords": ["upload", "file upload", "webshell", "web shell"],
        "severity": "high",
    },
    "path_traversal": {
        "keywords": ["traversal", "path traversal", "lfi", "rfi", "dotdotpwn"],
        "severity": "high",
    },
    "open_port": {
        "keywords": ["open port", "nmap", "port scan", "service scan"],
        "severity": "medium",
    },
    "information_disclosure": {
        "keywords": ["disclosure", "info leak", "error message", "stack trace", "debug"],
        "severity": "low",
    },
    "weak_password": {
        "keywords": ["password", "weak", "brute force", "hydra", "crack", "hash", "john", "hashcat"],
        "severity": "high",
    },
    "misconfiguration": {
        "keywords": ["misconfig", "default", "directory listing", "cors", "hsts"],
        "severity": "medium",
    },
    "authentication_bypass": {
        "keywords": ["bypass", "auth bypass", "authentication bypass", "session", "jwt"],
        "severity": "critical",
    },
    "ssrf": {
        "keywords": ["ssrf", "server-side request", "request forgery"],
        "severity": "high",
    },
    "xxe": {
        "keywords": ["xxe", "xml external entity", "xml injection"],
        "severity": "high",
    },
    "deserialization": {
        "keywords": ["deserialization", "serialize", "pickle", "php unserialize", "java deserialize"],
        "severity": "critical",
    },
    "privilege_escalation": {
        "keywords": ["privesc", "privilege escalation", "suid", "sudo", "linpeas", "winpeas", "powerup"],
        "severity": "high",
    },
}


class VulnerabilityFinding:
    def __init__(self, title: str, severity: str, source: str, description: str = "", target: str = "", evidence: str = "", remediation: str = ""):
        self.id = hashlib.md5(f"{title}:{target}:{source}".encode()).hexdigest()[:12]
        self.title = title
        self.severity = severity.lower() if severity.lower() in FINDING_SEVERITIES else "info"
        self.source = source
        self.description = description
        self.target = target
        self.evidence = evidence[:2000] if evidence else ""
        self.remediation = remediation
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.cvss_score = self._infer_cvss()
        self.category = self._classify()

    def _classify(self) -> str:
        tl = f"{self.title} {self.description}".lower()
        for cat, info in VULNERABILITY_PATTERNS.items():
            if any(k in tl for k in info["keywords"]):
                return cat
        return "general"

    def _infer_cvss(self) -> float:
        mapping = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
        return mapping.get(self.severity, 5.0)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "category": self.category,
            "source": self.source,
            "target": self.target,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "timestamp": self.timestamp,
        }


class VulnerabilityAggregator:
    def __init__(self):
        self.findings: list[VulnerabilityFinding] = []

    def add_finding(self, finding: VulnerabilityFinding):
        existing = [f for f in self.findings if f.id == finding.id]
        if not existing:
            self.findings.append(finding)

    def parse_nmap_output(self, output: str, target: str) -> list[VulnerabilityFinding]:
        findings = []
        for line in output.split("\n"):
            m = re.search(r"(\d+)/tcp\s+open\s+(\S+)", line)
            if m:
                port, service = m.group(1), m.group(2)
                findings.append(VulnerabilityFinding(
                    title=f"Open port {port}/{service}",
                    severity="medium",
                    source="nmap",
                    target=target,
                    description=f"Port {port} ({service}) is open and accessible",
                    evidence=line.strip(),
                    remediation=f"Close port {port} if not required, or restrict access with firewall rules",
                ))
        return findings

    def parse_nikto_output(self, output: str, target: str) -> list[VulnerabilityFinding]:
        findings = []
        for line in output.split("\n"):
            if "+" in line and any(k in line.lower() for k in ["vuln", "cve", "warning", "error", "risk"]):
                findings.append(VulnerabilityFinding(
                    title=line.strip().lstrip("+ ") or f"Nikto finding on {target}",
                    severity="medium",
                    source="nikto",
                    target=target,
                    description=line.strip()[:200],
                    evidence=line.strip(),
                ))
        return findings

    def parse_nuclei_output(self, output: str, target: str) -> list[VulnerabilityFinding]:
        findings = []
        for line in output.split("\n"):
            if "[critical]" in line.lower() or "[high]" in line.lower() or "[medium]" in line.lower():
                parts = line.strip().split()
                sev = "critical" if "[critical]" in line.lower() else "high" if "[high]" in line.lower() else "medium"
                findings.append(VulnerabilityFinding(
                    title=line.strip()[:100],
                    severity=sev,
                    source="nuclei",
                    target=target,
                    evidence=line.strip(),
                ))
        return findings

    def aggregate_from_text(self, text: str, source: str, target: str = "") -> list[VulnerabilityFinding]:
        findings = []
        lines = text.split("\n")
        for line in lines:
            for cat, info in VULNERABILITY_PATTERNS.items():
                if any(k in line.lower() for k in info["keywords"]):
                    findings.append(VulnerabilityFinding(
                        title=line.strip()[:100] or f"{cat} detected",
                        severity=info["severity"],
                        source=source,
                        target=target,
                        description=line.strip()[:300],
                        evidence=line.strip(),
                    ))
                    break
        return findings

    def get_statistics(self) -> dict:
        counts = {"total": len(self.findings), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        categories = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            categories[f.category] = categories.get(f.category, 0) + 1
        return {"counts": counts, "categories": categories, "findings": [f.to_dict() for f in self.findings]}


async def aggregate_findings(text: str, source: str, target: str = "") -> str:
    agg = VulnerabilityAggregator()
    findings = agg.aggregate_from_text(text, source, target)
    for f in findings:
        agg.add_finding(f)
    return json.dumps(agg.get_statistics(), indent=2)


async def normalize_tool_output(tool: str, output: str, target: str = "") -> str:
    agg = VulnerabilityAggregator()
    findings = []
    if tool == "nmap":
        findings = agg.parse_nmap_output(output, target)
    elif tool == "nikto":
        findings = agg.parse_nikto_output(output, target)
    elif tool == "nuclei":
        findings = agg.parse_nuclei_output(output, target)
    else:
        findings = agg.aggregate_from_text(output, tool, target)
    for f in findings:
        agg.add_finding(f)
    return json.dumps(agg.get_statistics(), indent=2)


async def get_finding_summary(findings_json: str = "[]") -> str:
    try:
        raw = json.loads(findings_json) if isinstance(findings_json, str) else findings_json
    except json.JSONDecodeError:
        return json.dumps({"error": "Invalid JSON input"})
    agg = VulnerabilityAggregator()
    for item in raw:
        f = VulnerabilityFinding(
            title=item.get("title", "Unknown"),
            severity=item.get("severity", "info"),
            source=item.get("source", "manual"),
            target=item.get("target", ""),
            description=item.get("description", ""),
            evidence=item.get("evidence", ""),
            remediation=item.get("remediation", ""),
        )
        agg.add_finding(f)
    return json.dumps(agg.get_statistics(), indent=2)
