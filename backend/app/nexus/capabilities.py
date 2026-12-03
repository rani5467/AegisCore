"""P4-B.1/P4-B.2: Canonical capability registry for the planner.

The planner must only ever propose tools that can actually execute. This module
builds a single capability view derived from:

1. installed binaries (``shutil.which``)
2. ``TOOL_SPECS`` (the typed execution-policy registry)
3. MCP registry (bridge tools, when enabled)
4. skill availability (scripts usable through the skill dispatcher)
5. current execution policy (risk class, HITL requirement, scope rules)
6. target/scope constraints (e.g. ``local_http_fetch`` is loopback-only)

Each capability exposes: tool, category, installed, policy_allowed,
requires_hitl, risk_class, valid_usage_summary, supported_arguments,
unavailable_reason. The planner prompt receives ONLY these; unknown tools are
rejected before execution by the planner preflight.
"""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from app.core.exec_gate import TOOL_SPECS, HITL_RISK_CLASSES, RiskClass

# ── Capability categories ─────────────────────────────────────────────────────

CATEGORY_LABELS: Dict[str, str] = {
    "service_discovery": "Service discovery (identify what runs on the target)",
    "port_scanning": "Port scanning (find open ports)",
    "http_fingerprinting": "HTTP fingerprinting (identify web server/tech stack)",
    "http_enumeration": "HTTP enumeration (find directories/paths on web apps)",
    "http_request": "HTTP request/response (fetch pages, submit forms)",
    "web_vuln": "Web vulnerability scanning",
    "dns": "DNS enumeration",
    "binary_analysis": "Binary/file analysis",
    "smb": "SMB enumeration",
    "tcp_interaction": "Raw TCP interaction (banners, protocols)",
    "network_general": "General network tools (ping, traceroute)",
    "credential_cracking": "Credential/hash cracking",
    "file_read": "Local file inspection",
    "file_search": "Local file search",
}

# tool -> primary category
TOOL_CATEGORIES: Dict[str, str] = {
    "nmap": "service_discovery",
    "masscan": "port_scanning",
    "rustscan": "port_scanning",
    "nc": "tcp_interaction",
    "ncat": "tcp_interaction",
    "socat": "tcp_interaction",
    "tcp_client": "tcp_interaction",
    "tcp_hex": "tcp_interaction",
    "tcp_interact": "tcp_interaction",
    "whatweb": "http_fingerprinting",
    "nikto": "web_vuln",
    "nuclei": "web_vuln",
    "dalfox": "web_vuln",
    "sqlmap": "web_vuln",
    "wpscan": "web_vuln",
    "curl": "http_request",
    "wget": "http_request",
    "local_http_fetch": "http_request",
    "sandbox_python": "sandboxed_execution",
    "browser_observe": "http_fingerprinting",
    "http_request": "http_request",
    "gobuster": "http_enumeration",
    "ffuf": "http_enumeration",
    "dirb": "http_enumeration",
    "dirsearch": "http_enumeration",
    "feroxbuster": "http_enumeration",
    "wfuzz": "http_enumeration",
    "dirbuster": "http_enumeration",
    "httpx": "http_fingerprinting",
    "katana": "http_enumeration",
    "dig": "dns",
    "host": "dns",
    "nslookup": "dns",
    "dnsrecon": "dns",
    "dnsenum": "dns",
    "fierce": "dns",
    "enum4linux": "smb",
    "smbmap": "smb",
    "rpcclient": "smb",
    "smbclient": "smb",
    "netexec": "smb",
    "crackmapexec": "smb",
    "file": "binary_analysis",
    "strings": "binary_analysis",
    "objdump": "binary_analysis",
    "readelf": "binary_analysis",
    "checksec": "binary_analysis",
    "gdb": "binary_analysis",
    "radare2": "binary_analysis",
    "nm": "binary_analysis",
    "hydra": "credential_cracking",
    "medusa": "credential_cracking",
    "ncrack": "credential_cracking",
    "john": "credential_cracking",
    "hashcat": "credential_cracking",
    "ping": "network_general",
    "ip": "network_general",
    "traceroute": "network_general",

    "whois": "dns",
    "searchsploit": "file_search",
    "tcpdump": "network_general",
    "ssh": "network_general",
    "sshpass": "network_general",
    "cat": "file_read",
    "head": "file_read",
    "tail": "file_read",
    "grep": "file_search",
    "find": "file_search",
    "ls": "file_read",
    "xxd": "binary_analysis",
    "exiftool": "binary_analysis",
    "binwalk": "binary_analysis",
    "tshark": "file_search",
}

# Non-gate "phantom" tools that must NEVER be proposed (P4-B.1).
PHANTOM_TOOLS: Set[str] = {
    "browser", "browser_navigate", "browser_get_source", "browser_extract_forms",
    "browser_extract_links", "browser_execute_js", "browser_close",
    "run_tcp_interact", "run_tcp_client", "run_find", "run_ls", "run_file",
    "run_grep", "run_tshark", "run_hashcat", "run_john",
}

# Interpreters and shell wrappers the gate always rejects (P4-B.1).
FORBIDDEN_TOOLS: Set[str] = {
    "python3", "python", "perl", "ruby", "bash", "sh", "zsh", "node", "php", "lua",
}

BUILTIN_TOOLS: Set[str] = {"local_http_fetch", "http_request", "browser_observe",
                           "tcp_client", "tcp_hex", "tcp_interact", "sandbox_python"}

WORDLIST_TOOLS: Set[str] = {
    "gobuster", "ffuf", "dirb", "dirsearch", "feroxbuster", "wfuzz",
}
DEFAULT_RUNTIME_WORDLIST = "/usr/share/wordlists/dirb/common.txt"


def runtime_wordlist_path() -> str:
    """Return the operator-provided wordlist path accepted by the gate."""
    return os.environ.get("AEGISCORE_WORDLIST_PATH", DEFAULT_RUNTIME_WORDLIST)


def required_resource_status(tool: str) -> Tuple[bool, str]:
    """Report real non-binary prerequisites without fabricating resources."""
    if tool in WORDLIST_TOOLS:
        resource_path = runtime_wordlist_path()
        if not os.path.isfile(resource_path):
            return False, f"required wordlist unavailable: {resource_path}"
    return True, ""

# Per-tool usage summaries (what the tool does + valid invocation shape).
USAGE: Dict[str, str] = {
    "nmap": "port/service scan: nmap -sV -sC -p <ports> <host>",
    "masscan": "fast port scan: masscan <host> -p <ports> --rate 1000",
    "rustscan": "fast port scan: rustscan -a <host> --range <ports>",
    "nc": "raw TCP: nc -v <host> <port> (read banner)",
    "ncat": "raw TCP: ncat -v <host> <port> (read banner)",
    "socat": "raw TCP: socat - TCP:<host>:<port>",
    "whatweb": "web fingerprint: whatweb -a 3 <url>",
    "nikto": "web vuln scan: nikto -h <host> or nikto -h <url>",
    "nuclei": "template vuln scan: nuclei -u <url> -silent",
    "sqlmap": "SQLi test: sqlmap -u <url> --batch --level 1",
    "wpscan": "WordPress scan: wpscan --url <url> --enumerate",
    "curl": "HTTP client & banner probe: curl -s -i <url> or curl -s -I <url>; POST form: curl -s -X POST -d 'k=v' <url>; JSON: curl -s -X POST -H 'Content-Type: application/json' -d '{\"k\":\"v\"}' <url>",
    "wget": "HTTP client: wget -q -O - <url>",
    "local_http_fetch": "internal loopback HTTP fetch shim (use curl instead): curl -s -i <url>",
    "sandbox_python": "execute custom security test scripts in isolated sandbox container: sandbox_python <script_path> [--timeout N]",
    "browser_observe": "observe ONE in-scope page (mission host only): browser_observe <http://HOST:PORT/path>; returns links/forms/inputs/scripts/API requests/security headers/cookie+storage METADATA (never values)/console/technologies; bounded+redacted, no JS execution",
    "http_request": "policy-controlled HTTP request (server-side, SSRF policy applies): http_request [-m GET|POST|HEAD] [--data 'k=v&k2=v2'] <url>",
    "gobuster": "dir bruteforce: gobuster dir -u <url> -w <configured-runtime-wordlist>",
    "ffuf": "fuzz dirs: ffuf -w <configured-runtime-wordlist> -u <url>/FUZZ",
    "dirb": "dir bruteforce: dirb <url> <configured-runtime-wordlist>",
    "dirsearch": "dir bruteforce: dirsearch -u <url> -w <configured-runtime-wordlist>",
    "feroxbuster": "feroxbuster -u <url> -w <configured-runtime-wordlist>",
    "wfuzz": "fuzz: wfuzz -w <configured-runtime-wordlist> -u <url>/FUZZ",
    "httpx": "HTTP probe: httpx -u <url> -sc -title",
    "katana": "crawl: katana -u <url> -d 2",
    "dig": "DNS query: dig <domain> +short",
    "host": "DNS query: host <domain>",
    "nslookup": "DNS query: nslookup <domain>",
    "dnsrecon": "DNS recon: dnsrecon -d <domain>",
    "dnsenum": "DNS enum: dnsenum <domain>",
    "fierce": "DNS recon: fierce --domain <domain>",
    "enum4linux": "SMB enum: enum4linux -a <host>",
    "smbmap": "SMB shares: smbmap -H <host>",
    "rpcclient": "SMB RPC: rpcclient -U '' -N <host>",
    "smbclient": "SMB client: smbclient -L //<host> -N",
    "netexec": "SMB/multi-protocol: netexec smb <host>",
    "crackmapexec": "SMB/multi-protocol: crackmapexec smb <host>",
    "file": "identify file: file <path>",
    "strings": "extract strings: strings <path>",
    "objdump": "disassemble: objdump -d <path>",
    "readelf": "ELF headers: readelf -a <path>",
    "checksec": "binary protections: checksec --file=<path>",
    "gdb": "debugger: gdb -batch -ex 'info functions' <path>",
    "radare2": "RE framework: r2 -q -c 'aaa; afl' <path>",
    "nm": "symbols: nm -a <path>",
    "hydra": "login bruteforce: hydra -l <user> -P <passlist> <host> <service>",
    "medusa": "login bruteforce: medusa -h <host> -u <user> -P <passlist> -M <service>",
    "john": "hash crack: john --format=<fmt> <hashfile>",
    "hashcat": "hash crack: hashcat -m <mode> <hashfile> <wordlist>",
    "ping": "host reachability: ping -c 1 <host>",
    "traceroute": "route trace: traceroute -n <host>",
    "whois": "domain info: whois <domain>",
    "searchsploit": "exploit search: searchsploit <keyword>",
    "tcpdump": "capture: tcpdump -i <iface> -c 10",
    "ssh": "remote shell: ssh -o StrictHostKeyChecking=no <user>@<host> <cmd>",
    "sshpass": "password ssh: sshpass -p <pass> ssh <user>@<host> <cmd>",
    "cat": "read file: cat <path>",
    "head": "read file head: head -n <N> <path>",
    "tail": "read file tail: tail -n <N> <path>",
    "grep": "search text: grep <pattern> <path>",
    "find": "find files: find <dir> -iname '<pattern>'",
    "ls": "list dir: ls -la <dir>",
    "xxd": "hex dump: xxd <path>",
    "exiftool": "metadata: exiftool <path>",
    "binwalk": "embedded files: binwalk <path>",
    "tshark": "pcap analysis: tshark -r <pcap> -Y <filter>",
    "dalfox": "XSS scan: dalfox url <url>",
    "dirbuster": "dir bruteforce: dirbuster -u <url>",
}

# Goal keywords -> preferred capability categories (P4-B.2).
_GOAL_RULES: List[Tuple[Tuple[str, ...], Set[str]]] = [
    (("http", "web", "website", "app", "login", "portal", "80", "8080", "8443", "5000", "3000", "admin"),
     {"http_fingerprinting", "http_enumeration", "http_request", "web_vuln", "service_discovery"}),
    (("scan", "port", "service", "recon", "enumerat", "discover", "nmap", "open port"),
     {"port_scanning", "service_discovery", "http_fingerprinting"}),
    (("binary", "elf", "revers", "disassem", "shellcode", "checksec", "buffer", "overflow", "strings"),
     {"binary_analysis", "file_search"}),
    (("smb", "445", "windows share", "netbios", "samba", "enum4linux"),
     {"smb", "service_discovery"}),
    (("dns", "domain", "subdomain", "zone", "whois"),
     {"dns"}),
    (("sql", "sqli", "injection", "database", "db"),
     {"web_vuln", "http_request", "http_fingerprinting"}),
    (("ssh", "port 22"),
     {"network_general", "service_discovery"}),
    (("password", "brute", "crack", "hash", "hydra", "login"),
     {"credential_cracking"}),
    (("pcap", "capture", "forensic", "tshark", "wireshark"),
     {"file_search", "binary_analysis"}),
    (("tcp", "banner", "protocol", "netcat", "nc ", "port 6"),
     {"tcp_interaction", "port_scanning"}),
    (("ctf", "challenge", "root-me", "flag"),
     {"service_discovery", "tcp_interaction", "file_read", "binary_analysis"}),
]

DEFAULT_CATEGORIES: Set[str] = {"service_discovery", "http_fingerprinting",
                                "port_scanning"}


@dataclass(frozen=True)
class Capability:
    tool: str
    category: str
    installed: bool
    policy_allowed: bool
    requires_hitl: bool
    risk_class: str
    valid_usage_summary: str
    supported_arguments: Tuple[str, ...] = field(default_factory=tuple)
    unavailable_reason: str = ""
    resource_ready: bool = True

    def render_for_model(self, index: int) -> str:
        status = "available"
        if not self.installed:
            status = f"UNAVAILABLE ({self.unavailable_reason})"
        elif not self.policy_allowed:
            status = f"UNAVAILABLE ({self.unavailable_reason})"
        elif not self.resource_ready:
            status = f"UNAVAILABLE ({self.unavailable_reason})"
        return (
            f"{index}. {self.tool} [{self.category}] {status}\n"
            f"   usage: {self.valid_usage_summary}\n"
            f"   risk: {self.risk_class} | hitl: {'yes' if self.requires_hitl else 'no'}"
        )


def _installed(tool: str) -> bool:
    if tool in BUILTIN_TOOLS:
        return True
    return shutil.which(tool) is not None


def _supported_arguments(tool: str) -> Tuple[str, ...]:
    spec = TOOL_SPECS.get(tool)
    if spec is None:
        return ()
    args: List[str] = []
    for flag, fs in spec.flags.items():
        args.append(flag + (" <value>" if fs.takes_value else ""))
    return tuple(args[:24])


def matching_categories(goal: str) -> Set[str]:
    """P4-B.2: map a goal string to preferred capability categories."""
    goal_lower = (goal or "").lower()
    matched: Set[str] = set()
    for keywords, cats in _GOAL_RULES:
        if any(kw in goal_lower for kw in keywords):
            matched |= cats
    return matched or set(DEFAULT_CATEGORIES)


def build_capabilities(*, scope_localhost: bool = True) -> Dict[str, Capability]:
    """Canonical registry: one Capability per proposal-able tool."""
    caps: Dict[str, Capability] = {}
    for tool in TOOL_SPECS:
        if tool in FORBIDDEN_TOOLS:
            continue
        if tool in PHANTOM_TOOLS:
            continue
        spec = TOOL_SPECS[tool]
        if tool not in TOOL_CATEGORIES:
            continue
        category = TOOL_CATEGORIES[tool]
        installed = _installed(tool)
        policy_allowed = True
        unavailable_reason = ""
        resource_ready, resource_reason = required_resource_status(tool)
        if tool == "local_http_fetch":
            policy_allowed = scope_localhost
            unavailable_reason = "" if scope_localhost else "scope: localhost only"
        if not installed:
            unavailable_reason = "not installed"
        elif not resource_ready:
            unavailable_reason = resource_reason
        caps[tool] = Capability(
            tool=tool,
            category=category,
            installed=installed,
            policy_allowed=policy_allowed,
            requires_hitl=spec.risk in HITL_RISK_CLASSES,
            risk_class=spec.risk.value,
            valid_usage_summary=USAGE.get(tool, f"{tool}: see supported arguments"),
            supported_arguments=_supported_arguments(tool),
            unavailable_reason=unavailable_reason,
            resource_ready=resource_ready,
        )
    return caps


def get_capabilities(goal: str, *, scope_localhost: bool = True,
                     include_unavailable: bool = True,
                     max_items: int = 24) -> List[Capability]:
    """Ranked capability list relevant to ``goal`` (P4-B.2).

    Ordering: relevant categories first, available tools before unavailable
    ones, then the rest of the registry.
    """
    cats = matching_categories(goal)
    all_caps = build_capabilities(scope_localhost=scope_localhost)

    def sort_key(cap: Capability) -> Tuple[int, int, str]:
        relevance = 0 if cap.category in cats else 1
        # This API may be used to display both ready and unavailable options;
        # preserve goal relevance here. The model-facing prompt below removes
        # unavailable capabilities entirely.
        usable = 0 if (cap.installed and cap.policy_allowed) else 1
        return (relevance, usable, cap.tool)

    ordered = sorted(all_caps.values(), key=sort_key)
    if not include_unavailable:
        ordered = [c for c in ordered if c.installed and c.policy_allowed and c.resource_ready]
    return ordered[:max_items]


def render_capability_prompt(goal: str, *, scope_localhost: bool = True) -> str:
    """The capability block injected into planner/reflection prompts."""
    caps = get_capabilities(goal, scope_localhost=scope_localhost,
                            include_unavailable=False)
    lines = [
        "<available-capabilities>",
        "ONLY the tools below are executable. Tools not listed DO NOT EXIST "
        "and are rejected before execution.",
        "",
    ]
    for i, c in enumerate(caps, start=1):
        lines.append(c.render_for_model(i))
    lines.append("</available-capabilities>")
    return "\n".join(lines)


def nearby_capabilities(tool: str, *, scope_localhost: bool = True,
                        limit: int = 5) -> List[str]:
    """Same-category alternatives for a failed/unknown tool (P4-B.1.4)."""
    cat = TOOL_CATEGORIES.get(tool)
    if not cat:
        return []
    out: List[str] = []
    for name, c in build_capabilities(scope_localhost=scope_localhost).items():
        if name == tool:
            continue
        if c.category == cat and c.installed and c.policy_allowed and c.resource_ready:
            out.append(name)
    return out[:limit]


# ── P4-B.1.3: deterministic preflight before the FIRST execution ─────────────

def preflight_steps(steps: Iterable[Dict], *, scope_localhost: bool = True) -> List[Dict]:
    """Check every planned step against the real capability registry.

    Returns a list of violations:
    ``{"step_id", "tool", "reason", "alternatives"}``.
    """
    caps = build_capabilities(scope_localhost=scope_localhost)
    violations: List[Dict] = []
    for step in steps:
        tool = step.get("tool") or ""
        cmd = step.get("command") or ""
        if cmd:
            try:
                import shlex
                tool = shlex.split(cmd)[0].split("(", 1)[0]  # browser_navigate(url=...) -> browser_navigate
            except ValueError:
                continue
        if tool in PHANTOM_TOOLS:
            violations.append({
                "step_id": step.get("id"),
                "tool": tool,
                "reason": "UNKNOWN_TOOL (phantom capability, not executable)",
                "alternatives": nearby_capabilities(tool, scope_localhost=scope_localhost),
            })
            continue
        if tool in FORBIDDEN_TOOLS:
            violations.append({
                "step_id": step.get("id"),
                "tool": tool,
                "reason": "INTERPRETER_DENIED (not permitted through the gate)",
                "alternatives": nearby_capabilities(tool, scope_localhost=scope_localhost),
            })
            continue
        if tool not in TOOL_SPECS:
            violations.append({
                "step_id": step.get("id"),
                "tool": tool,
                "reason": "UNKNOWN_TOOL (not in the execution-policy registry)",
                "alternatives": nearby_capabilities(tool, scope_localhost=scope_localhost),
            })
            continue
        cap = caps.get(tool)
        if cap is not None and not cap.installed:
            violations.append({
                "step_id": step.get("id"),
                "tool": tool,
                "reason": f"TOOL_NOT_INSTALLED ({cap.unavailable_reason})",
                "alternatives": nearby_capabilities(tool, scope_localhost=scope_localhost),
            })
            continue
        if cap is not None and not cap.resource_ready:
            violations.append({
                "step_id": step.get("id"),
                "tool": tool,
                "reason": f"RESOURCE_UNAVAILABLE ({cap.unavailable_reason})",
                "alternatives": nearby_capabilities(tool, scope_localhost=scope_localhost),
            })
            continue
        if cap is not None and not cap.policy_allowed:
            violations.append({
                "step_id": step.get("id"),
                "tool": tool,
                "reason": f"SCOPE_DENIED ({cap.unavailable_reason})",
                "alternatives": nearby_capabilities(tool, scope_localhost=scope_localhost),
            })
    return violations


# ── P4-B.6: adjacent-service hints from evidence ──────────────────────────────

_REF_RE = re.compile(
    r"(?i)(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{2,5}))"
    r"|(?:port|ports?)\s+(\d{2,5})\s*(?:/tcp)?\s*(?:open|is open|running)"
    r"|(\d{1,5})/(?:tcp|udp)\s+open"
)

_IP_PORT_RE = re.compile(r"127\.0\.0\.1:(\d{2,5})")


def extract_service_hints(text: str, current_ports: Set[int], host: str = "127.0.0.1") -> List[str]:
    """Discover references to open/listening ports inside tool output.

    P4-B.6: when evidence references a service on a different port, the
    planner may propose scanning that port — preserves the actual target host.
    """
    hints: List[str] = []
    if not text:
        return hints
    target_h = host or "127.0.0.1"
    for m in _REF_RE.finditer(text):
        p = m.group(1) or m.group(2) or m.group(3)
        if p and int(p) not in current_ports:
            hints.append(f"{target_h}:{p}")
    for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b", text):
        h_str, p_str = m.group(1), m.group(2)
        p = int(p_str)
        if p not in current_ports:
            hint = f"{h_str}:{p}"
            if hint not in hints:
                hints.append(hint)
    for m in _IP_PORT_RE.finditer(text):
        p = int(m.group(1))
        if p not in current_ports:
            hint = f"{target_h}:{p}"
            if hint not in hints:
                hints.append(hint)
    # dedupe preserving order
    seen: Set[str] = set()
    out: List[str] = []
    for h in hints:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out[:8]
