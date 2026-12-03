import json
import time
import shlex
import logging
from typing import Any, Optional

_logger = logging.getLogger(__name__)

BB_PHASES = [
    {
        "name": "recon",
        "title": "Reconnaissance",
        "description": "Subdomain discovery, DNS enumeration, technology fingerprinting",
        "tools": ["nmap", "whatweb", "curl"],
        "prompts": [
            "Run whatweb against the target to identify web technologies",
            "Use nmap to discover open ports and services",
            "Check DNS records for subdomains",
        ],
    },
    {
        "name": "http",
        "title": "HTTP Analysis",
        "description": "HTTP header inspection, response analysis, endpoint discovery",
        "tools": ["curl", "nmap", "whatweb"],
        "prompts": [
            "Inspect HTTP response headers for security misconfigurations",
            "Check for missing security headers (HSTS, CSP, X-Frame-Options)",
            "Identify hidden endpoints and API routes",
        ],
    },
    {
        "name": "content",
        "title": "Content Discovery",
        "description": "Directory brute-forcing, file enumeration, parameter discovery",
        "tools": ["gobuster", "ffuf", "dirb"],
        "prompts": [
            "Brute-force directories using common wordlists",
            "Discover hidden files and backup extensions",
            "Find exposed configuration files and sensitive data",
        ],
    },
    {
        "name": "param",
        "title": "Parameter Analysis",
        "description": "GET/POST parameter fuzzing, injection point discovery, reflection testing",
        "tools": ["ffuf", "curl", "python3"],
        "prompts": [
            "Fuzz URL parameters for reflection points",
            "Test POST parameters for input handling",
            "Check for parameter pollution and type juggling",
        ],
    },
    {
        "name": "vuln",
        "title": "Vulnerability Hunting",
        "description": "Automated vulnerability scanning, manual technique testing (XSS, SQLi, SSRF, etc.)",
        "tools": ["nuclei", "sqlmap", "python3", "curl"],
        "prompts": [
            "Run nuclei for automated CVE and misconfiguration scanning",
            "Test identified endpoints for SQL injection",
            "Check for XSS in reflected parameters",
            "Probe for SSRF in external resource fetching endpoints",
        ],
    },
    {
        "name": "osint",
        "title": "OSINT Gathering",
        "description": "Public information collection, certificate transparency, Shodan, email enumeration",
        "tools": ["curl", "python3"],
        "prompts": [
            "Search certificate transparency logs for subdomains",
            "Query Shodan for exposed services and vulnerabilities",
            "Check for leaked credentials in public breaches",
        ],
    },
]


class BugBountyWorkflowManager:
    def __init__(self, target: str):
        self.target = target
        self.results: dict[str, list[dict]] = {p["name"]: [] for p in BB_PHASES}
        self.status: dict[str, str] = {p["name"]: "pending" for p in BB_PHASES}
        self.start_time = time.time()
        self.id = f"bb_{int(self.start_time)}"

    def get_phase_info(self, phase_name: str) -> Optional[dict]:
        for p in BB_PHASES:
            if p["name"] == phase_name:
                return p
        return None

    def generate_commands(self, phase_name: str) -> list[list[str]]:
        from urllib.parse import urlparse
        phase = self.get_phase_info(phase_name)
        if not phase:
            return []
        commands = []
        target = self.target
        if not target.startswith("http://") and not target.startswith("https://"):
            target = f"http://{target}"
        
        parsed = urlparse(target)
        host = parsed.hostname or self.target.split("/")[0].split(":")[0] or "127.0.0.1"

        if phase_name == "recon":
            commands.append(["nmap", "-sT", "-sV", "-T4", "--open", host])
            commands.append(["whatweb", "-a", "3", target])
            commands.append(["curl", "-s", "-I", target])
        elif phase_name == "http":
            commands.append(["curl", "-s", "-D-", target])
            commands.append(["nmap", "-sT", "-p", "80,443,8080,8443",
                             "--script", "http-security-headers", host])
        elif phase_name == "content":
            commands.append(["gobuster", "dir", "-u", target,
                             "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "20"])
        elif phase_name == "param":
            commands.append(["curl", "-s", target])
        elif phase_name == "vuln":
            commands.append(["nuclei", "-u", target, "-severity", "critical,high,medium", "-silent"])
            commands.append(["curl", "-s", target])
        elif phase_name == "osint":
            domain = host
            commands.append(["curl", "-s", f"https://crt.sh/?q=%25.{domain}&output=json"])

        return commands

    def process_output(self, phase_name: str, command: str, output: str, return_code: int):
        self.results[phase_name].append({
            "command": command,
            "output": output[:2000] if output else "(No output received)",
            "return_code": return_code,
            "timestamp": time.time(),
        })
        current = self.status.get(phase_name, "pending")
        if return_code == 0:
            self.status[phase_name] = "done"
        elif current != "done":
            self.status[phase_name] = "done" if len(output or "") > 0 else "failed"

    def get_summary(self) -> dict:
        elapsed = time.time() - self.start_time
        completed = sum(1 for s in self.status.values() if s == "done")
        total = len(self.status)
        return {
            "id": self.id,
            "target": self.target,
            "status": "running" if any(s == "running" for s in self.status.values()) else "complete",
            "phases_completed": f"{completed}/{total}",
            "phase_status": dict(self.status),
            "elapsed_seconds": round(elapsed, 1),
            "result_count": sum(len(v) for v in self.results.values()),
        }

    def get_full_report(self) -> dict:
        report = self.get_summary()
        report["phases"] = {}
        for phase in BB_PHASES:
            pname = phase["name"]
            report["phases"][pname] = {
                "title": phase["title"],
                "status": self.status[pname],
                "findings": self.results[pname],
            }
        return report


async def run_bug_bounty_scan(target: str, phases: Optional[list[str]] = None) -> dict:
    from app.services.gated_exec import gated_exec, deprecated_action
    manager = BugBountyWorkflowManager(target)
    phase_list = phases or [p["name"] for p in BB_PHASES]

    for pname in phase_list:
        manager.status[pname] = "running"
        for argv in manager.generate_commands(pname):
            if pname == "content":
                # P5b: system wordlists are SafePath-protected — the action is
                # deterministically deprecated, never executed.
                wordlist = argv[argv.index("-w") + 1] if "-w" in argv else ""
                try:
                    from app.core.paths import check_operation, SafePathError
                    check_operation(wordlist, "read")
                except SafePathError:
                    manager.results[pname].append({
                        "command": " ".join(argv),
                        "output": f"SafePath-protected wordlist not expressible: {wordlist}",
                        "return_code": -2,
                        "timestamp": time.time(),
                    })
                    continue
                dep = deprecated_action("content discovery wordlist is not "
                                        "expressible as typed argv")
                manager.results[pname].append({
                    "command": " ".join(argv),
                    "output": dep.stderr,
                    "return_code": dep.return_code,
                    "timestamp": time.time(),
                })
                continue
            if pname == "osint":
                # P5b: crt.sh lookups go through the SSRF policy fetcher.
                from app.core.url_policy import fetch_with_policy, SSRFError
                domain = target.replace("http://", "").replace("https://", "").split("/")[0]
                try:
                    resp = await fetch_with_policy(f"https://crt.sh/?q=%25.{domain}&output=json")
                    body = resp.get("body", "") if isinstance(resp, dict) else str(resp)
                    manager.results[pname].append({
                        "command": " ".join(argv),
                        "output": body[:2000],
                        "return_code": 0,
                        "timestamp": time.time(),
                    })
                except SSRFError as e:
                    manager.results[pname].append({
                        "command": " ".join(argv),
                        "output": f"[POLICY] crt.sh blocked by SSRF policy: {e}",
                        "return_code": -2,
                        "timestamp": time.time(),
                    })
                continue
            result = await gated_exec(argv, source="bug-bounty", timeout=120)
            manager.process_output(pname, " ".join(argv),
                                   result.stdout if result.return_code == 0 else result.stderr,
                                   result.return_code)
        if manager.status[pname] == "running":
            manager.status[pname] = "done"

    return manager.get_full_report()


def parse_bb_phases(phases_str: str = "") -> list[str]:
    if not phases_str:
        return [p["name"] for p in BB_PHASES]
    valid = {p["name"] for p in BB_PHASES}
    requested = [p.strip().lower() for p in phases_str.split(",")]
    return [p for p in requested if p in valid]
