import json
import shlex
import shutil
import logging
import asyncio
import re
from typing import Optional, Dict, Any, List

_logger = logging.getLogger(__name__)

OSINT_SOURCES = {
    "subfinder": {
        "description": "Fast passive subdomain discovery tool leveraging public DNS and passive OSINT feeds",
        "cli": "subfinder",
        "install": "apt install subfinder || go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    },
    "theharvester": {
        "description": "Public search engine intelligence — harvesting emails, subdomains, hosts, and employee names",
        "cli": "theHarvester",
        "install": "apt install theharvester",
    },
    "wafw00f": {
        "description": "Web Application Firewall fingerprinting tool detecting 150+ WAF and CDN signatures",
        "cli": "wafw00f",
        "install": "apt install wafw00f || pip install wafw00f",
    },
    "sherlock": {
        "description": "Hunt down target social media accounts by username across 400+ social networks",
        "cli": "sherlock",
        "install": "apt install sherlock || pip install sherlock-project",
    },
    "whois": {
        "description": "WHOIS domain registration lookup — registrant, registrar, nameservers, creation dates",
        "cli": "whois",
        "install": "apt install whois",
    },
    "dig": {
        "description": "DNS interrogation utility — queries A, AAAA, MX, TXT, NS, and SOA records",
        "cli": "dig",
        "install": "apt install bind9-dnsutils",
    },
    "assetfinder": {
        "description": "Find domains and subdomains related to a given target domain",
        "cli": "assetfinder",
        "install": "go install github.com/tomnomnom/assetfinder@latest",
    },
    "crtsh": {
        "description": "Certificate Transparency logs — discover active/historical subdomains from TLS certificates",
        "cli": None,
        "install": "Uses crt.sh API (no install needed)",
    },
    "browser_agent": {
        "description": "Headless Chromium browser engine for active web scraping, Single Page App rendering, and DOM analysis",
        "cli": "chromium",
        "install": "apt install chromium",
    },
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
            name: (shutil.which(info["cli"]) is not None if info["cli"] else (name == "crtsh"))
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

    def get_all_sources(self) -> dict:
        return {name: self.check_source(name) for name in OSINT_SOURCES}

    def generate_commands(self, source: str, query: str) -> list[str]:
        if source == "subfinder":
            return [f"subfinder -d {shlex.quote(query)} -silent"]
        elif source == "theharvester":
            cli = "theHarvester" if shutil.which("theHarvester") else "theharvester"
            return [f"{cli} -d {shlex.quote(query)} -b crtsh"]
        elif source == "wafw00f":
            target = query if query.startswith("http") else f"https://{query}"
            return [f"wafw00f {shlex.quote(target)}"]
        elif source == "sherlock":
            return [f"sherlock --local --timeout 10 {shlex.quote(query)}"]
        elif source == "whois":
            return [f"whois {shlex.quote(query)}"]
        elif source == "dig":
            return [f"dig +noall +answer {shlex.quote(query)} ANY"]
        elif source == "assetfinder":
            return [f"assetfinder --subs-only {shlex.quote(query)}"]
        elif source == "crtsh":
            return [f"curl -s 'https://crt.sh/?q=%25.{shlex.quote(query)}&output=json' 2>/dev/null"]
        elif source == "shodan":
            return [
                f"shodan search {shlex.quote(query)} 2>/dev/null | head -30",
                f"shodan host {shlex.quote(query)} 2>/dev/null | head -30",
            ]
        elif source == "censys":
            return [f"censys search {shlex.quote(query)} 2>/dev/null | head -30"]
        elif source == "hibp":
            return [f"curl -s 'https://haveibeenpwned.com/api/v3/breachedaccount/{shlex.quote(query)}' 2>/dev/null"]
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
            return f"$ crt.sh {query}\n{body[:4000]}"
        except SSRFError as e:
            return f"$ crt.sh {query}\n[POLICY] crt.sh lookup blocked by SSRF policy: {e}"
        except Exception as e:
            return f"$ crt.sh {query}\n[ERROR] Failed to query crt.sh: {e}"

    commands = mgr.generate_commands(source, query)
    outputs = []
    for cmd in commands:
        if cmd.startswith("echo"):
            outputs.append(f"$ {cmd}\n(Notice: Manual API key or interactive setup required)")
            continue
        argv = cmd.replace(" 2>/dev/null", "").replace(" | head -30", "").replace(" | head -50", "").split()
        res = await gated_exec(argv, source="osint", timeout=45)
        out = res.stdout if res.return_code == 0 else (res.stderr or res.stdout)
        outputs.append(f"$ {cmd}\n{out[:4000]}")
    return "\n---\n".join(outputs)


async def run_osint_browse(url: str, timeout_ms: int = 15000) -> Dict[str, Any]:
    """Execute live headless Chromium browsing using Chrome DevTools Protocol.

    Extracts DOM links, interactive forms, background API requests, cookies,
    technologies, and page title from single-page applications and dynamic sites.
    """
    from app.services.browser_agent import ObserveBrowser
    target = url if url.startswith("http") else f"https://{url}"
    try:
        obs = ObserveBrowser(target, timeout_ms=timeout_ms)
        data = await obs.run()
        if isinstance(data, dict):
            return data
        return {"raw": str(data)}
    except Exception as e:
        _logger.warning("Browser OSINT crawl failed for %s: %s", target, e)
        return {"error": f"Browser observation failed: {e}", "url": target}


async def run_osint_mission(
    domain: str,
    username: Optional[str] = None,
    include_browser: bool = True,
    browser_timeout_ms: int = 12000
) -> Dict[str, Any]:
    """Autonomous end-to-end OSINT mission utilizing authentic system tools.

    Orchestrates:
    1. DNS & WHOIS reconnaissance (dig, whois)
    2. Subdomain discovery (subfinder, crt.sh, assetfinder)
    3. WAF & perimeter fingerprinting (wafw00f)
    4. Active headless Chromium browser crawl (DOM, SPA links, APIs, cookies, techs)
    5. Personnel & social identity correlation (sherlock, theHarvester)
    6. MITRE ATT&CK reconnaissance mapping
    """
    from app.services.gated_exec import gated_exec
    from app.core.url_policy import fetch_with_policy, SSRFError

    clean_domain = domain.strip().lower()
    if clean_domain.startswith("http://"):
        clean_domain = clean_domain[7:]
    elif clean_domain.startswith("https://"):
        clean_domain = clean_domain[8:]
    clean_domain = clean_domain.split("/")[0].split(":")[0]

    mission_results = {
        "target_domain": clean_domain,
        "phases_executed": [],
        "dns": {},
        "whois": "",
        "subdomains": [],
        "waf": "",
        "browser_intel": {},
        "social_profiles": [],
        "mitre_attack": [
            {"id": "T1595.002", "name": "Active Scanning: Vulnerability Scanning"},
            {"id": "T1592", "name": "Gather Victim Host Information"},
            {"id": "T1589", "name": "Gather Victim Identity Information"},
            {"id": "T1590", "name": "Gather Victim Network Information"},
            {"id": "T1593", "name": "Search Open Websites/Domains"},
            {"id": "T1594", "name": "Search Victim-Owned Websites"}
        ],
    }

    # Phase 1: DNS Resolution (dig)
    try:
        dig_res = await gated_exec(["dig", "+short", clean_domain], source="osint", timeout=10)
        ips = [ip.strip() for ip in dig_res.stdout.splitlines() if ip.strip()]
        mission_results["dns"]["a_records"] = ips
        mission_results["phases_executed"].append("dns_interrogation")
    except Exception as e:
        mission_results["dns"]["error"] = str(e)

    # Phase 2: Subdomain Enumeration (subfinder + crt.sh)
    subdomains_found = set()
    if shutil.which("subfinder"):
        try:
            sf_res = await gated_exec(["subfinder", "-d", clean_domain, "-silent"], source="osint", timeout=30)
            for line in sf_res.stdout.splitlines():
                sub = line.strip().lower()
                if sub and clean_domain in sub:
                    subdomains_found.add(sub)
            mission_results["phases_executed"].append("subfinder_enumeration")
        except Exception as e:
            _logger.warning("subfinder execution error: %s", e)

    # Certificate Transparency fallback/enrichment
    try:
        crt_url = f"https://crt.sh/?q=%25.{clean_domain}&output=json"
        res = await fetch_with_policy(crt_url, method="GET", timeout=15)
        raw_json = res.get("body", "") if isinstance(res, dict) else str(res)
        entries = json.loads(raw_json)
        for item in entries:
            name_val = item.get("name_value", "")
            for part in name_val.split("\n"):
                p = part.strip().lower()
                if p and clean_domain in p and "*" not in p:
                    subdomains_found.add(p)
        mission_results["phases_executed"].append("cert_transparency_crtsh")
    except Exception:
        pass

    mission_results["subdomains"] = sorted(list(subdomains_found))

    # Phase 3: WAF Detection (wafw00f)
    if shutil.which("wafw00f"):
        try:
            target_url = f"http://{clean_domain}" if clean_domain in ("127.0.0.1", "localhost") else f"https://{clean_domain}"
            waf_res = await gated_exec(["wafw00f", target_url], source="osint", timeout=20)
            clean_waf = "\n".join([l for l in waf_res.stdout.splitlines() if "[*]" in l or "[+]" in l or "[-]" in l])
            mission_results["waf"] = clean_waf or "No WAF detected / Clean response"
            mission_results["phases_executed"].append("waf_fingerprinting")
        except Exception as e:
            mission_results["waf"] = f"WAF detection error: {e}"

    # Phase 4: Headless Browser Crawling
    if include_browser:
        target_web = f"http://{clean_domain}:3000" if clean_domain == "127.0.0.1" else f"https://{clean_domain}"
        b_data = await run_osint_browse(target_web, timeout_ms=browser_timeout_ms)
        mission_results["browser_intel"] = {
            "title": b_data.get("page", {}).get("title"),
            "technologies": b_data.get("technologies", []),
            "links_extracted": len(b_data.get("links", [])),
            "sample_links": [l.get("path") for l in b_data.get("links", [])[:10]],
            "api_endpoints": [a.get("url") for a in b_data.get("api_requests", [])[:10]],
            "security_headers": b_data.get("security_headers", {}),
            "missing_headers": b_data.get("missing_security_headers", []),
        }
        mission_results["phases_executed"].append("browser_spa_crawl")

    # Phase 5: Identity & Username Correlation (sherlock)
    if username and shutil.which("sherlock"):
        try:
            clean_user = username.strip()
            sh_res = await gated_exec(["sherlock", "--local", "--timeout", "10", clean_user], source="osint", timeout=30)
            socials = []
            for line in sh_res.stdout.splitlines():
                if "[+]" in line and "http" in line:
                    socials.append(line.replace("[+]", "").strip())
            mission_results["social_profiles"] = socials
            mission_results["phases_executed"].append("sherlock_social_intel")
        except Exception as e:
            _logger.warning("sherlock execution error: %s", e)

    return mission_results


async def run_osint_full(domain: str) -> str:
    """Legacy compatibility wrapper executing full OSINT mission and returning formatted JSON."""
    results = await run_osint_mission(domain, include_browser=False)
    return json.dumps(results, indent=2)
