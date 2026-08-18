import json
import shlex
import shutil
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

OSINT_SOURCES = {
    "shodan": {
        "description": "Internet device search engine — find exposed services, CVEs, open ports",
        "cli": "shodan",
        "install": "pip install shodan",
    },
    "censys": {
        "description": "Internet asset discovery — certificates, services, vulnerabilities",
        "cli": "censys",
        "install": "pip install censys",
    },
    "hibp": {
        "description": "Have I Been Pwned — check if emails/accounts appear in known breaches",
        "cli": None,
        "install": "pip install hibpcli || use curl API",
    },
    "crtsh": {
        "description": "Certificate Transparency logs — discover subdomains from SSL certificates",
        "cli": None,
        "install": "Uses crt.sh API (no install needed)",
    },
    "hunterio": {
        "description": "Email hunter — find email addresses associated with a domain",
        "cli": None,
        "install": "Uses hunter.io API (no install needed)",
    },
    "builtwith": {
        "description": "Website technology profiler — detect frameworks, analytics, hosting",
        "cli": None,
        "install": "Uses builtwith.com API (no install needed)",
    },
}


class OSINTManager:
    def __init__(self):
        self.available = {
            name: (shutil.which(info["cli"]) is not None if info["cli"] else False)
            for name, info in OSINT_SOURCES.items()
        }

    def check_source(self, source: str) -> dict:
        info = OSINT_SOURCES.get(source)
        if not info:
            return {"error": f"Unknown source: {source}. Available: {', '.join(OSINT_SOURCES.keys())}"}
        return {
            "source": source,
            "description": info["description"],
            "available": self.available.get(source, False),
            "install": info["install"],
        }

    def generate_commands(self, source: str, query: str) -> list[str]:
        if source == "shodan":
            return [
                f"shodan search {shlex.quote(query)} 2>/dev/null | head -30",
                f"shodan host {shlex.quote(query)} 2>/dev/null | head -30",
            ]
        elif source == "censys":
            return [
                f"censys search {shlex.quote(query)} 2>/dev/null | head -30",
            ]
        elif source == "crtsh":
            return [
                f"curl -s 'https://crt.sh/?q=%25.{shlex.quote(query)}&output=json' 2>/dev/null",
            ]
        elif source == "hibp":
            return [
                f"curl -s 'https://haveibeenpwned.com/api/v3/breachedaccount/{shlex.quote(query)}' 2>/dev/null",
            ]
        elif source == "hunterio":
            return [
                f"echo 'Hunter.io requires API key. Set HUNTERIO_API_KEY env var.'",
                f"curl -s 'https://api.hunter.io/v2/domain-search?domain={shlex.quote(query)}&api_key=$HUNTERIO_API_KEY' 2>/dev/null | head -50",
            ]
        elif source == "builtwith":
            return [
                f"echo 'BuiltWith requires API key. Set BUILTWITH_API_KEY env var.'",
                f"curl -s 'https://api.builtwith.com/v21/api.json?KEY=$BUILTWITH_API_KEY&LOOKUP={shlex.quote(query)}' 2>/dev/null | head -50",
            ]
        return [f"echo 'No command for {source}'"]


async def run_osint_lookup(source: str, query: str) -> str:
    from app.services.gated_exec import gated_exec
    mgr = OSINTManager()
    info = mgr.check_source(source)
    if "error" in info:
        return json.dumps(info)
    if source == "crtsh":
        from app.core.url_policy import fetch_with_policy, SSRFError
        try:
            result = await fetch_with_policy(f"https://crt.sh/?q=%25.{query}&output=json")
            body = result.get("body", "") if isinstance(result, dict) else str(result)
            return f"$ crt.sh {query}\n{body[:2000]}"
        except SSRFError as e:
            return f"$ crt.sh {query}\n[POLICY] crt.sh lookup blocked by SSRF policy: {e}"
    commands = mgr.generate_commands(source, query)
    outputs = []
    for cmd in commands:
        argv = cmd.replace(" 2>/dev/null", "").replace(" | head -30", "").split()
        res = await gated_exec(argv, source="osint", timeout=30)
        out = res.stdout if res.return_code == 0 else res.stderr
        outputs.append(f"$ {cmd}\n{out[:2000]}")
    return "\n---\n".join(outputs)


async def run_osint_full(domain: str) -> str:
    crtsh = ""
    try:
        import asyncio
        from app.core.url_policy import fetch_with_policy, SSRFError
        crtsh_url = f"https://crt.sh/?q=%25.{shlex.quote(domain)}&output=json"
        try:
            result = await fetch_with_policy(crtsh_url, method="GET", timeout=20)
            crtsh = result["body"][:2000]
        except SSRFError as e:
            crtsh = f"(SSRF policy: {e})"
    except Exception:
        crtsh = "(error fetching crt.sh data)"

    return json.dumps({
        "domain": domain,
        "certificate_transparency_subdomains": crtsh,
        "note": "Use individual source lookups for Shodan, Censys, HIBP, Hunter.io, BuiltWith (require API keys or CLI tools)",
    }, indent=2)
