"""
AegisCore MCP Bridge v2.0
Integrates 100+ security tools from AegisCore into the CyberAI FastAPI backend.
All tools run as real Kali Linux shell commands via asyncio subprocess.
Results are broadcast over WebSocket and logged to evidence_log.md.
"""
import asyncio
import json
import os
import shutil
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Optional
from fastmcp import FastMCP
from fastapi import FastAPI
from app.api.ws import broadcast
from app.nexus import memory
from app.services import task_manager, kali
import shlex

mcp = FastMCP("AegisCore-Kali-Bridge")

import logging

EVIDENCE_LOG = os.path.join(os.path.dirname(__file__), "..", "..", "..", "evidence_log.md")
_bridge_logger = logging.getLogger(__name__)


def log_evidence(
    tool: str,
    cmd: str,
    output: str,
    organization_id: str | None = None,
    workspace_id: str | None = None,
):
    """Append redacted tool output strictly to the active tenant's isolated evidence log."""
    from app.core.secret_redaction import redact_all_credentials, redact_retrieved_credentials
    from app.services import ctf_logger

    org_id, ws_id = ctf_logger._resolve_evidence_scope(
        organization_id=organization_id,
        workspace_id=workspace_id,
    )
    clean_cmd = redact_all_credentials(str(cmd))
    clean_out = redact_retrieved_credentials(redact_all_credentials(str(output)[:4000]))
    ctf_logger.log_evidence(
        category=tool,
        source=clean_cmd,
        data=clean_out,
        organization_id=org_id,
        workspace_id=ws_id,
    )


# Tenant-bound active mission tracking (no shared mutable global mission fallback)
_MISSION_CTX_VAR: ContextVar[Optional[tuple[str, str, str]]] = ContextVar(
    "aegiscore_mcp_mission", default=None
)
_TENANT_ACTIVE_MISSIONS: dict[tuple[str, str], str] = {}


def _resolve_mcp_tenant_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    """Fail-closed TenantContext scope resolution for MCP bridge operations."""
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError("TENANT_CONTEXT_REQUIRED: Active validated TenantContext required for MCP operations")
    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError("TENANT_CONTEXT_EXPIRED: Active validated TenantContext required for MCP operations")
    ctx_org = str(getattr(ctx, "organization_id", "") or "").strip()
    ctx_ws = str(getattr(ctx, "workspace_id", "") or "").strip()
    if not ctx_org:
        raise ValueError("TENANT_ORGANIZATION_REQUIRED: Active organization_id required")
    if not ctx_ws:
        raise ValueError("TENANT_WORKSPACE_REQUIRED: Active workspace_id required")
    if organization_id is not None and str(organization_id).strip() != ctx_org:
        raise ValueError("CROSS_TENANT_DENIED: Explicit organization_id mismatches active TenantContext")
    if workspace_id is not None and str(workspace_id).strip() != ctx_ws:
        raise ValueError("CROSS_TENANT_DENIED: Explicit workspace_id mismatches active TenantContext")
    return ctx_org, ctx_ws


def set_current_mission_id(
    mission_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """Bind active mission_id strictly to the validated (organization_id, workspace_id) tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope(organization_id, workspace_id)
    clean_mid = (mission_id or "").strip()
    if not clean_mid:
        raise ValueError("INVALID_MISSION_ID: mission_id cannot be empty")
    _TENANT_ACTIVE_MISSIONS[(org_id, ws_id)] = clean_mid
    return _MISSION_CTX_VAR.set((org_id, ws_id, clean_mid))


def resolve_active_mission_id(
    mission_id: Optional[str] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str, str]:
    """Resolve (organization_id, workspace_id, mission_id) strictly within validated tenant scope.

    Never returns 'default_mission' without a valid TenantContext.
    """
    org_id, ws_id = _resolve_mcp_tenant_scope(organization_id, workspace_id)
    if mission_id is not None and str(mission_id).strip():
        return org_id, ws_id, str(mission_id).strip()
    cv_entry = _MISSION_CTX_VAR.get(None)
    if cv_entry is not None and len(cv_entry) == 3:
        cv_org, cv_ws, cv_mid = cv_entry
        if cv_org == org_id and cv_ws == ws_id and str(cv_mid).strip():
            return org_id, ws_id, str(cv_mid).strip()
    bound_mid = _TENANT_ACTIVE_MISSIONS.get((org_id, ws_id))
    if bound_mid:
        return org_id, ws_id, bound_mid
    return org_id, ws_id, f"ws_{ws_id}"


async def run_tool(tool: str, cmd: list[str], timeout: int = 300, background: bool = False, mission_id: str = None, stdin_input: str = "", user: str = "") -> str:
    """Execute a Kali command. 5-minute hard timeout enforced to prevent zombies.

    Every argv is validated by the central execution gate (P1-A). Pipes are
    not permitted via MCP — each tool call is a single command.
    P1-F: ``user`` defaults to the authenticated principal recorded by the
    middleware (never a hardcoded identity).
    """
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    from app.core.request_identity import current_user_name

    org_id, ws_id = _resolve_mcp_tenant_scope()

    if any("|" in part for part in cmd):
        return f"[!] Piped commands are not permitted via the MCP bridge. Use individual tool calls."

    if not cmd or not cmd[0]:
        return "[!] Empty MCP command."

    try:
        result = await exec_gate(
            ExecRequest(argv=cmd, source=f"mcp:{tool}",
                        user=user or current_user_name(),
                        timeout=timeout, stdin_input=stdin_input or None),
        )
    except GateDenied as e:
        await broadcast(
            "terminal",
            {"output": str(e), "tool": tool, "status": "security_error"},
            organization_id=org_id,
            workspace_id=ws_id,
        )
        return f"[!] {e}"

    _INTERNAL_GATE_TOOLS = frozenset({
        "local_http_fetch", "http_request", "browser_observe",
        "tcp_interact", "tcp_client", "tcp_hex",
    })
    if cmd[0] not in _INTERNAL_GATE_TOOLS and not shutil.which(cmd[0]):
        msg = f"[!] Tool '{cmd[0]}' not found on PATH. Install it with: apt install {cmd[0]}"
        await broadcast(
            "terminal",
            {"output": msg, "tool": tool},
            organization_id=org_id,
            workspace_id=ws_id,
        )
        return msg

    cmd_str = " ".join(cmd)

    async def _execute():
        output = result.get("output", "")
        await broadcast(
            "terminal",
            {"output": output, "tool": tool, "command": cmd_str, "status": "completed"},
            organization_id=org_id,
            workspace_id=ws_id,
        )
        try:
            log_evidence(tool, cmd_str, output, organization_id=org_id, workspace_id=ws_id)
        except ValueError as e:
            msg = str(e)
            if "CROSS_TENANT_DENIED" in msg or "MISMATCH" in msg or "EXPIRED" in msg:
                raise
            # Never fall back to a shared file when no workspace TenantContext is active.
            _bridge_logger.warning(
                "Evidence logging skipped for tool=%s: active workspace TenantContext is required",
                tool,
            )
        except Exception as e:
            _bridge_logger.warning("Evidence logging failed for tool=%s: %s", tool, type(e).__name__)
        try:
            m_org, m_ws, active_mission = resolve_active_mission_id(
                mission_id=mission_id,
                organization_id=org_id,
                workspace_id=ws_id,
            )
            memory.store_tool_output(
                step_id=f"{tool}_{int(time.time())}",
                tool=tool,
                command=cmd_str,
                output=output,
                mission_id=active_mission,
                organization_id=m_org,
                workspace_id=m_ws,
            )
        except ValueError as e:
            msg = str(e)
            if "CROSS_TENANT_DENIED" in msg or "MISMATCH" in msg or "EXPIRED" in msg:
                raise
            _bridge_logger.warning(
                "Tool output memory skipped for tool=%s: active workspace TenantContext is required",
                tool,
            )
        except Exception:
            pass
        return output

    if background:
        task_id = await task_manager.create_task(
            tool, cmd_str, _execute(), organization_id=org_id, workspace_id=ws_id
        )
        msg = f"[*] Background Task Started. ID: {task_id}"
        await broadcast(
            "terminal",
            {"output": msg, "tool": tool, "task_id": task_id, "status": "running"},
            organization_id=org_id,
            workspace_id=ws_id,
        )
        return msg
    else:
        return await _execute()


# ── P-AUDIT BYPASS-10: free-form flags denylist ──────────────────────────────
# Many MCP tools accept a free-form ``flags: str`` parameter that is split with
# shlex and appended to the tool argv.  shlex.split() prevents metacharacter
# injection but still allows arbitrary flag injection (e.g. nxc --exec-method
# smbexec -x whoami).  ExecGate's ToolSpec schemas catch many of these, but
# we add an explicit denylist at the MCP layer as defense-in-depth.

_MCP_FLAG_DENYLIST = frozenset({
    # netexec / crackmapexec execution flags
    "--exec-method", "-x", "--command",
    # sqlmap OS interaction
    "--os-shell", "--os-pwn", "--os-smbrelay", "--sql-shell",
    "--file-read", "--file-write", "--file-dest", "--eval",
    # nmap NSE path traversal
    "--datadir", "--servicedb", "--versiondb",
    # general interpreter invocations
    "--script-shell", "-e", "--exec", "--execute",
})


def _validate_mcp_flags(flags_tokens: list, tool_name: str) -> None:
    """Reject known exploitation flags before they reach ExecGate.

    Raises ValueError if any denylisted flag is found.
    This is defense-in-depth; ExecGate ToolSpec validation is the authoritative
    check — this catches them earlier with a clearer error message.
    """
    for tok in flags_tokens:
        # Normalise --flag=value → --flag
        flag_name = tok.split("=", 1)[0] if tok.startswith("-") else tok
        if flag_name in _MCP_FLAG_DENYLIST:
            raise ValueError(
                f"[MCP] Flag {flag_name!r} is not permitted for {tool_name} "
                "via the MCP interface. Use the structured typed parameters instead."
            )


# ═══════════════════════════════════════════════════════════════
# RECONNAISSANCE & NETWORK SCANNING
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_nmap(target: str, flags: str = "-sV -T4 --open"):
    """Nmap port/service scan. flags: e.g. '-sV -T4 --open -p 80,443'"""
    _tokens = shlex.split(flags)
    _validate_mcp_flags(_tokens, "nmap")
    return await run_tool("nmap", ["nmap"] + _tokens + [target])



@mcp.tool
async def run_nmap_advanced(target: str, scan_type: str = "-sS", ports: str = "", os_detection: bool = True):
    """Advanced Nmap with OS detection and NSE scripts."""
    cmd = ["nmap", scan_type, "-sV", "-sC"]
    if os_detection:
        cmd += ["-O"]
    if ports:
        cmd += ["-p", ports]
    cmd += ["--open", "-T4", target]
    return await run_tool("nmap_advanced", cmd)

@mcp.tool
async def run_masscan(target: str, rate: int = 1000, ports: str = "1-65535"):
    """Masscan high-speed port scanner."""
    return await run_tool("masscan", ["masscan", "-p", ports, "--rate", str(rate), target])

@mcp.tool
async def run_rustscan(target: str, ports: str = "", ulimit: int = 5000):
    """RustScan ultra-fast scanner."""
    cmd = ["rustscan", "-a", target, "--ulimit", str(ulimit)]
    if ports:
        cmd += ["-p", ports]
    return await run_tool("rustscan", cmd)

@mcp.tool
async def run_arp_scan(interface: str = "eth0"):
    """ARP scan for local network host discovery."""
    return await run_tool("arp-scan", ["arp-scan", "-I", interface, "--localnet"])

@mcp.tool
async def run_nbtscan(target: str):
    """NBTscan NetBIOS name scan."""
    return await run_tool("nbtscan", ["nbtscan", "-r", target])

@mcp.tool
async def run_autorecon(target: str):
    """AutoRecon comprehensive multi-tool scan."""
    return await run_tool("autorecon", ["autorecon", target], timeout=600)

# ═══════════════════════════════════════════════════════════════
# WEB APPLICATION SCANNING
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_gobuster(target: str, mode: str = "dir", wordlist: str = "/usr/share/wordlists/dirb/common.txt", extensions: str = "php,html,js,txt"):
    """Gobuster directory/DNS fuzzer."""
    cmd = ["gobuster", mode, "-u", target, "-w", wordlist, "-t", "50"]
    if mode == "dir":
        cmd += ["-x", extensions]
    return await run_tool("gobuster", cmd)

@mcp.tool
async def run_ffuf(target: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", extensions: str = "", method: str = "GET"):
    """FFUF web fuzzer."""
    cmd = ["ffuf", "-u", target.rstrip("/") + "/FUZZ", "-w", wordlist, "-X", method, "-t", "50", "-c"]
    if extensions:
        cmd += ["-e", extensions]
    return await run_tool("ffuf", cmd)

@mcp.tool
async def run_feroxbuster(target: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt"):
    """Feroxbuster recursive content discovery."""
    return await run_tool("feroxbuster", ["feroxbuster", "-u", target, "-w", wordlist, "--no-state", "-t", "50"])

@mcp.tool
async def run_dirsearch(target: str, extensions: str = "php,html,js,txt,bak"):
    """Dirsearch web path scanner."""
    return await run_tool("dirsearch", ["python3", "/usr/lib/python3/dist-packages/dirsearch/dirsearch.py", "-u", target, "-e", extensions, "--format=plain"] if not shutil.which("dirsearch") else ["dirsearch", "-u", target, "-e", extensions])

@mcp.tool
async def run_nikto(target: str, flags: str = ""):
    """Nikto web vulnerability scanner."""
    cmd = ["nikto", "-h", target]
    if flags:
        cmd += shlex.split(flags)
    return await run_tool("nikto", cmd, timeout=600)

@mcp.tool
async def run_nuclei(target: str, severity: str = "critical,high", tags: str = "", templates: str = ""):
    """Nuclei vulnerability scanner with severity filter."""
    cmd = ["nuclei", "-u", target, "-severity", severity, "-silent"]
    if tags:
        cmd += ["-tags", tags]
    if templates:
        cmd += ["-t", templates]
    return await run_tool("nuclei", cmd, timeout=600)

@mcp.tool
async def run_wpscan(target: str, flags: str = "--enumerate vp,u"):
    """WPScan WordPress vulnerability scanner."""
    return await run_tool("wpscan", ["wpscan", "--url", target] + shlex.split(flags))

@mcp.tool
async def run_wafw00f(target: str):
    """WAF fingerprinting tool."""
    return await run_tool("wafw00f", ["wafw00f", target])

# ═══════════════════════════════════════════════════════════════
# EXPLOITATION
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_sqlmap(target_url: str, flags: str = "--batch --level=1 --risk=1"):
    """SQLmap SQL injection tester."""
    return await run_tool("sqlmap", ["sqlmap", "-u", target_url] + shlex.split(flags), timeout=600)

@mcp.tool
async def run_searchsploit(query: str):
    """Search Exploit-DB for known vulnerabilities."""
    return await run_tool("searchsploit", ["searchsploit", query])

_MSF_ALLOWED_VERBS = frozenset({
    "use", "set", "unset", "unsetg", "setg", "run", "check", "exploit",
    "sessions", "back", "exit",
})


@mcp.tool
async def run_metasploit(rhost: str, exploit_path: str, options: str = ""):
    """Run a Metasploit module via msfconsole.

    P1-F: the console script is written to a temporary RESOURCE FILE (one
    command per line, verbs allowlisted) and executed with ``msfconsole -q -r
    <file>``. The old single ``-x`` string mixed everything into one argv
    token that no typed schema could meaningfully constrain.
    """
    import re as _re
    import tempfile

    def _sanitize_line(line: str) -> str:
        line = line.strip()
        if not line:
            return ""
        verb = line.split(None, 1)[0].lower()
        if verb not in _MSF_ALLOWED_VERBS:
            raise ValueError(f"msf command not allowed: {line[:60]!r}")
        return line

    lines = [f"use {exploit_path}", f"set RHOSTS {rhost}"]
    for opt in options.split(";"):
        opt = opt.strip()
        if opt:
            lines.append(opt)
    lines += ["run", "exit"]
    try:
        clean = [_sanitize_line(ln) for ln in lines]
    except ValueError as e:
        return f"[!] {e}"
    fd, res_path = tempfile.mkstemp(prefix="msf_rc_", suffix=".rc",
                                    dir=tempfile.gettempdir())
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(clean) + "\n")
    try:
        return await run_tool("metasploit", ["msfconsole", "-q", "-r", res_path],
                              timeout=300)
    finally:
        try:
            os.unlink(res_path)
        except OSError:
            pass

@mcp.tool
async def run_msfvenom(payload_type: str, lhost: str, lport: str, fmt: str = "elf", outfile: str = "/tmp/payload"):
    """Generate payloads with msfvenom."""
    return await run_tool("msfvenom", ["msfvenom", "-p", payload_type, f"LHOST={lhost}", f"LPORT={lport}", "-f", fmt, "-o", outfile])

@mcp.tool
async def run_hydra(target: str, service: str, userlist: str = "/usr/share/wordlists/metasploit/unix_users.txt", passlist: str = "/usr/share/wordlists/rockyou.txt"):
    """Hydra brute-force login cracker."""
    return await run_tool("hydra", ["hydra", "-L", userlist, "-P", passlist, target, service], timeout=600)

@mcp.tool
async def run_john(hash_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt"):
    """John the Ripper hash cracker."""
    return await run_tool("john", ["john", "--wordlist", wordlist, hash_file])

@mcp.tool
async def run_hashcat(hash_file: str, attack_mode: int = 0, hash_type: int = 0, wordlist: str = "/usr/share/wordlists/rockyou.txt"):
    """Hashcat GPU hash cracker."""
    return await run_tool("hashcat", ["hashcat", "-m", str(hash_type), "-a", str(attack_mode), hash_file, wordlist, "--force"])

# ═══════════════════════════════════════════════════════════════
# SMB / WINDOWS ENUMERATION
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_enum4linux(target: str, flags: str = "-a"):
    """enum4linux SMB enumeration."""
    return await run_tool("enum4linux", ["enum4linux", flags, target])

@mcp.tool
async def run_enum4linux_ng(target: str):
    """enum4linux-ng enhanced SMB enumeration."""
    return await run_tool("enum4linux-ng", ["enum4linux-ng", target, "-A"])

@mcp.tool
async def run_smbmap(target: str, user: str = "", password: str = ""):
    """SMBmap share enumeration."""
    cmd = ["smbmap", "-H", target]
    if user:
        cmd += ["-u", user, "-p", password]
    return await run_tool("smbmap", cmd)

@mcp.tool
async def run_rpcclient(target: str, commands: str = "enumdomusers;enumdomgroups"):
    """rpcclient RPC enumeration."""
    cmd_str = "\n".join(commands.split(";"))
    return await run_tool("rpcclient", ["rpcclient", "-U", "", "--no-pass", "-c", cmd_str, target])

@mcp.tool
async def run_netexec(target: str, protocol: str = "smb", flags: str = "--shares"):
    """NetExec (nxc) multi-protocol network executor."""
    _tokens = shlex.split(flags)
    _validate_mcp_flags(_tokens, "netexec")
    return await run_tool("netexec", ["nxc", protocol, target] + _tokens)

@mcp.tool
async def run_responder(interface: str = "eth0", duration: int = 60):
    """Responder LLMNR/NBT-NS/MDNS credential harvester (runs for duration seconds)."""
    cmd = ["timeout", str(duration), "responder", "-I", interface, "-rdwv"]
    return await run_tool("responder", cmd, timeout=duration + 10)

# ═══════════════════════════════════════════════════════════════
# WEB RECONNAISSANCE & OSINT
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_httpx(target: str, flags: str = "-tech-detect -status-code -title"):
    """httpx HTTP probe and technology detection."""
    return await run_tool("httpx", ["httpx", "-u", target] + shlex.split(flags))

@mcp.tool
async def run_katana(target: str, depth: int = 3):
    """Katana web crawler for endpoint discovery."""
    return await run_tool("katana", ["katana", "-u", target, "-d", str(depth), "-silent"])

@mcp.tool
async def run_subfinder(domain: str):
    """Subfinder passive subdomain enumeration."""
    return await run_tool("subfinder", ["subfinder", "-d", domain, "-silent"])

@mcp.tool
async def run_amass(domain: str, mode: str = "enum"):
    """Amass comprehensive subdomain enumeration."""
    return await run_tool("amass", ["amass", mode, "-d", domain], timeout=600)

@mcp.tool
async def run_gau(target: str):
    """GetAllUrls passive URL discovery."""
    return await run_tool("gau", ["gau", target])

@mcp.tool
async def run_waybackurls(target: str):
    """Wayback Machine URL discovery. The target is piped to the binary's
    stdin by the executor — never through a shell pipe."""
    return await run_tool("waybackurls", ["waybackurls"], timeout=120,
                          stdin_input=target + "\n")

@mcp.tool
async def run_arjun(target: str, method: str = "GET"):
    """Arjun HTTP parameter discovery."""
    return await run_tool("arjun", ["arjun", "-u", target, "-m", method])

@mcp.tool
async def run_paramspider(domain: str):
    """ParamSpider parameter mining."""
    return await run_tool("paramspider", ["paramspider", "-d", domain])

@mcp.tool
async def run_fierce(domain: str):
    """Fierce DNS reconnaissance."""
    return await run_tool("fierce", ["fierce", "--domain", domain])

@mcp.tool
async def run_dnsenum(domain: str):
    """DNSenum DNS enumeration."""
    return await run_tool("dnsenum", ["dnsenum", domain])

@mcp.tool
async def run_hakrawler(target: str, depth: int = 2):
    """Hakrawler web crawler. The target is piped to the binary's stdin by
    the executor — never through a shell pipe."""
    return await run_tool("hakrawler", ["hakrawler", "-d", str(depth)],
                          timeout=180, stdin_input=target + "\n")

# ═══════════════════════════════════════════════════════════════
# XSS & INJECTION TESTING
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_dalfox(target: str, flags: str = ""):
    """Dalfox XSS scanner."""
    cmd = ["dalfox", "url", target]
    if flags:
        cmd += shlex.split(flags)
    return await run_tool("dalfox", cmd)

@mcp.tool
async def run_xsser(target: str, flags: str = "--auto"):
    """XSSer automated XSS framework."""
    return await run_tool("xsser", ["xsser", "-u", target] + shlex.split(flags))

@mcp.tool
async def run_dotdotpwn(target: str, module: str = "http", depth: int = 3):
    """DotDotPwn path traversal fuzzer."""
    return await run_tool("dotdotpwn", ["dotdotpwn.pl", "-m", module, "-h", target, "-d", str(depth), "-b"])

@mcp.tool
async def run_jaeles(target: str, threads: int = 20):
    """Jaeles vulnerability scanner."""
    return await run_tool("jaeles", ["jaeles", "scan", "-u", target, "-t", str(threads)])

@mcp.tool
async def run_wfuzz(target: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", flags: str = "--hc 404"):
    """Wfuzz web application fuzzer."""
    return await run_tool("wfuzz", ["wfuzz", "-w", wordlist] + shlex.split(flags) + [target + "/FUZZ"])

# ═══════════════════════════════════════════════════════════════
# FORENSICS & BINARY ANALYSIS
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_strings(filepath: str, min_length: int = 6):
    """Extract printable strings from binary files."""
    return await run_tool("strings", ["strings", "-n", str(min_length), filepath])

@mcp.tool
async def run_binwalk(filepath: str, flags: str = "-e"):
    """Binwalk firmware/binary analysis."""
    return await run_tool("binwalk", ["binwalk", flags, filepath])

@mcp.tool
async def run_exiftool(filepath: str):
    """ExifTool metadata extraction."""
    return await run_tool("exiftool", ["exiftool", filepath])

@mcp.tool
async def run_volatility(memory_image: str, plugin: str = "pslist", profile: str = ""):
    """Volatility memory forensics."""
    cmd = ["vol3", "-f", memory_image, plugin] if not profile else ["vol.py", "--profile", profile, "-f", memory_image, plugin]
    return await run_tool("volatility", cmd, timeout=300)

@mcp.tool
async def run_foremost(filepath: str, output_dir: str = "/tmp/foremost_out"):
    """Foremost file carving."""
    return await run_tool("foremost", ["foremost", "-i", filepath, "-o", output_dir])

@mcp.tool
async def run_steghide(filepath: str, passphrase: str = ""):
    """Steghide steganography extraction."""
    cmd = ["steghide", "extract", "-sf", filepath, "-p", passphrase, "-f"]
    return await run_tool("steghide", cmd)

@mcp.tool
async def run_checksec(filepath: str):
    """Checksec binary security properties."""
    return await run_tool("checksec", ["checksec", "--file", filepath])

@mcp.tool
async def run_objdump(filepath: str, flags: str = "-d -M intel"):
    """Objdump binary disassembly."""
    return await run_tool("objdump", ["objdump"] + shlex.split(flags) + [filepath])

@mcp.tool
async def run_ropgadget(filepath: str):
    """ROPgadget ROP chain finder."""
    return await run_tool("ROPgadget", ["ROPgadget", "--binary", filepath])

@mcp.tool
async def run_gdb(filepath: str, commands: str = "info functions;quit"):
    """GDB debugger quick analysis."""
    gdb_cmds = "\n".join(commands.split(";"))
    return await run_tool("gdb", ["gdb", "-batch", "-ex", gdb_cmds, filepath])

@mcp.tool
async def run_radare2(filepath: str, commands: str = "aaa;afl;q"):
    """Radare2 binary analysis."""
    return await run_tool("radare2", ["r2", "-q", "-c", commands, filepath])

# ═══════════════════════════════════════════════════════════════
# TERMINAL UTILITY
# ═══════════════════════════════════════════════════════════════

# NOTE: `run_command` (arbitrary shell execution via MCP) has been REMOVED
# for security. It was reachable through unauthenticated MCP transport.

@mcp.tool
async def get_task_status(task_id: str):
    """Retrieve the status and output of a background task strictly within the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    task = task_manager.get_task(task_id, organization_id=org_id, workspace_id=ws_id)
    if not task:
        return f"Task {task_id} not found."
    return task

def _resolve_mcp_ghidra_binary(binary_path: str) -> str:
    """Enforce verified TenantContext + SafePath + tenant storage boundaries for MCP Ghidra tools."""
    from app.services.ghidra_headless_service import validate_tenant_binary_path

    org_id, ws_id = _resolve_mcp_tenant_scope()
    return str(validate_tenant_binary_path(binary_path, org_id, ws_id))


def _exec_mcp_ghidra(binary_path: str, error_prefix: str, action):
    from app.services.ghidra_headless_service import GhidraHeadlessService
    from app.core import config

    safe_path = _resolve_mcp_ghidra_binary(binary_path)
    try:
        service = GhidraHeadlessService(config.GHIDRA_INSTALL_DIR)
        return action(service, safe_path)
    except Exception as e:
        return f"{error_prefix}: {str(e)}"


@mcp.tool
async def analyze_binary_headless(binary_path: str):
    """Perform deep binary analysis using headless Ghidra within active tenant storage boundaries."""
    return _exec_mcp_ghidra(
        binary_path, "Headless Ghidra Error", lambda svc, p: svc.analyze_binary(p)
    )

@mcp.tool
async def run_ghidra_decompile(binary_path: str, function_name: str):
    """Decompile a function from a binary to C code using Ghidra."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra decompile error", lambda svc, p: svc.decompile_function(p, function_name)
    )

@mcp.tool
async def run_ghidra_xrefs(binary_path: str, address: str):
    """Get cross-references to and from a specific address in a binary using Ghidra. Shows what code calls this address (references_to) and what this address calls (references_from)."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra xrefs error", lambda svc, p: svc.get_xrefs(p, address)
    )

@mcp.tool
async def run_ghidra_rename_function(binary_path: str, old_name: str, new_name: str):
    """Rename a function in a binary using Ghidra for clearer reverse engineering analysis."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra rename error", lambda svc, p: svc.rename_function(p, old_name, new_name)
    )

@mcp.tool
async def run_ghidra_set_comment(binary_path: str, address: str, comment: str, comment_type: str = "plate"):
    """Set a comment at a specific address in a binary using Ghidra. Types: plate (default, boxed), pre (before instruction), post (after instruction), eol (end-of-line), repeatable (appears at all references)."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra set comment error", lambda svc, p: svc.set_comment(p, address, comment, comment_type)
    )

@mcp.tool
async def run_ghidra_rename_variable(binary_path: str, function_name: str, old_name: str, new_name: str):
    """Rename a local variable or parameter within a function using Ghidra."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra variable rename error", lambda svc, p: svc.rename_variable(p, function_name, old_name, new_name)
    )

@mcp.tool
async def run_ghidra_set_variable_type(binary_path: str, function_name: str, var_name: str, type_str: str):
    """Set the data type of a variable or parameter within a function. Examples: 'int', 'char', 'byte', 'uint', 'long', 'char *', 'void *'."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra set variable type error", lambda svc, p: svc.set_variable_type(p, function_name, var_name, type_str)
    )

@mcp.tool
async def run_ghidra_set_prototype(binary_path: str, function_name: str, return_type: str, params_json: str = "[]"):
    """Set the function signature (prototype) in Ghidra. Provide return_type and params_json as a JSON array of objects with 'name' and 'type' keys. Example: params_json='[{"name":"a","type":"int"},{"name":"b","type":"char"}]'"""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra set prototype error", lambda svc, p: svc.set_function_prototype(p, function_name, return_type, params_json)
    )

@mcp.tool
async def run_ghidra_search_functions(binary_path: str, pattern: str):
    """Search for functions in a binary by name pattern (case-insensitive). Returns matching function names, addresses, and body ranges."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra function search error", lambda svc, p: svc.search_functions(p, pattern)
    )

@mcp.tool
async def run_ghidra_list_functions(binary_path: str):
    """List all functions in a binary with their entry points using Ghidra."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list functions error", lambda svc, p: svc.list_functions(p)
    )

@mcp.tool
async def run_ghidra_list_strings(binary_path: str):
    """List all identifiable strings in a binary using Ghidra's analysis."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list strings error", lambda svc, p: svc.list_strings(p)
    )

@mcp.tool
async def run_ghidra_list_segments(binary_path: str):
    """List all memory segments/sections in a binary (e.g. .text, .data, .bss) with sizes and permissions."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list segments error", lambda svc, p: svc.list_segments(p)
    )

@mcp.tool
async def run_ghidra_list_imports(binary_path: str):
    """List all imported symbols (external library functions) used by the binary."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list imports error", lambda svc, p: svc.list_imports(p)
    )

@mcp.tool
async def run_ghidra_list_exports(binary_path: str):
    """List all exported symbols from the binary (functions and globals visible to other modules)."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list exports error", lambda svc, p: svc.list_exports(p)
    )

@mcp.tool
async def run_ghidra_disassemble(binary_path: str, function_name: str):
    """Disassemble a function to raw assembly instructions using Ghidra. Returns address, mnemonic, operands, and raw bytes for each instruction."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra disassemble error", lambda svc, p: svc.disassemble_function(p, function_name)
    )

@mcp.tool
async def run_ghidra_list_classes(binary_path: str):
    """List all classes/namespaces defined in a binary using Ghidra. Returns class names, method count, and member functions."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list classes error", lambda svc, p: svc.list_classes(p)
    )

@mcp.tool
async def run_ghidra_list_data(binary_path: str):
    """List defined data items (global variables, constants) in a binary using Ghidra. Excludes strings."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list data error", lambda svc, p: svc.list_data_items(p)
    )

@mcp.tool
async def run_ghidra_rename_data(binary_path: str, address: str, new_name: str):
    """Rename a data symbol at a specific address in a binary using Ghidra."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra rename data error", lambda svc, p: svc.rename_data(p, address, new_name)
    )

@mcp.tool
async def run_ghidra_decompile_by_address(binary_path: str, address: str):
    """Decompile the function containing a specific address using Ghidra. Returns function name and decompiled C code."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra decompile by address error", lambda svc, p: svc.decompile_by_address(p, address)
    )

@mcp.tool
async def run_ghidra_get_function_by_address(binary_path: str, address: str):
    """Find the function that contains a specific address using Ghidra. Returns function name, entry point, and body range."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra get function by address error", lambda svc, p: svc.get_function_by_address(p, address)
    )

@mcp.tool
async def run_ghidra_list_strings_filtered(binary_path: str, filter_str: str = ""):
    """List strings in a binary with optional filter. Returns all strings if filter_str is empty, or only strings containing the filter text (case-insensitive)."""
    return _exec_mcp_ghidra(
        binary_path, "Ghidra list strings filtered error", lambda svc, p: svc.list_strings_filtered(p, filter_str)
    )

@mcp.tool
async def run_socat_listen(port: int, output_file: str = "/tmp/socat_output.txt", timeout: int = 30):
    """Listen on a TCP port with socat and capture incoming data to output_file.
    P1-F: 'STDIO>/{file}' was never valid socat syntax — use unidirectional
    (-u) flow into an OPEN: file address."""
    res = await run_tool("socat", ["socat", "-u",
                                   f"TCP-LISTEN:{port},reuseaddr",
                                   f"OPEN:{output_file},creat,trunc"],
                         timeout=timeout)
    return f"{res}\n[capture written to {output_file}]"

@mcp.tool
async def run_socat_connect(host: str, port: int, data: str = ""):
    """Connect to a TCP service with socat, optionally send data."""
    cmd = ["socat", "-", f"TCP:{host}:{port}"]
    if data:
        return await run_tool("socat", cmd, stdin_input=data)
    return await run_tool("socat", cmd)

@mcp.tool
async def run_tcp_client(host: str, port: int, send_data: str = "", timeout: int = 10):
    """Connect to a TCP service, send optional data, receive response.
    Routes through canonical exec_gate with scope policy and audit controls."""
    cmd = ["tcp_client", str(host), str(port), "--timeout", str(timeout)]
    if send_data:
        cmd.extend(["--data", str(send_data)])
    return await run_tool("tcp_client", cmd, timeout=timeout, stdin_input=send_data or None)

@mcp.tool
async def run_tcp_hex_dump(host: str, port: int, timeout: int = 10):
    """Connect to a TCP service and dump the response as hex.
    Routes through canonical exec_gate with scope policy and audit controls."""
    cmd = ["tcp_hex", str(host), str(port), "--timeout", str(timeout)]
    return await run_tool("tcp_hex", cmd, timeout=timeout)

@mcp.tool
async def run_tcp_interact(host: str, port: int, steps_json: str, timeout: int = 10):
    """Multi-step TCP interaction with send-wait-receive cycles. Maintains ONE connection.
    steps_json: JSON array of step objects.
    Each step: {"send": "data to send", "expect": "optional string to wait for", "timeout": 5}
    Example steps_json: [{"send": "hello\\n", "expect": "name:", "timeout": 5}, {"send": "admin\\n", "expect": "menu:", "timeout": 5}]
    Routes through canonical exec_gate (PRIVILEGED risk class, scope enforcement, HITL)."""
    from app.services.tcp_interact_service import parse_steps
    try:
        parse_steps(steps_json)
    except (ValueError, json.JSONDecodeError) as e:
        return f"[!] Invalid steps JSON: {e}"
    cmd = ["tcp_interact", str(host), str(port), "--steps", str(steps_json), "--timeout", str(timeout)]
    return await run_tool("tcp_interact", cmd, timeout=timeout, stdin_input=str(steps_json))

@mcp.tool
async def run_searchsploit_advanced(query: str):
    """Search Exploit-DB for exploits matching a query."""
    return await run_tool("searchsploit", ["searchsploit", "--json", query])

@mcp.tool
async def run_check_architecture(filepath: str):
    """Detect architecture of a binary (ARM64, x86, etc.) and give execution advice."""
    from app.services.arch_detector import get_execution_advice
    return await get_execution_advice(filepath)

@mcp.tool
async def run_pwntools_check():
    """Check if pwntools is installed and provide a template for exploit development."""
    import shutil
    has_pwntools = shutil.which("python3") is not None
    template = (
        "from pwn import *\n"
        "# Connect to target\n"
        "io = remote('host', port)\n"
        "# Send payload\n"
        "payload = b'A' * 64 + b'<address>'\n"
        "io.send(payload)\n"
        "# Get response\n"
        "print(io.recvall().decode(errors='replace'))\n"
        "io.close()\n"
    )
    return f"pwntools available: {has_pwntools}\n\nTemplate:\n{template}"

@mcp.tool
async def run_auto_install(tool_name: str):
    """Attempt to auto-install a missing Kali tool."""
    return (f"Auto-install is not available through the typed execution gate. "
            f"Install manually: sudo apt install {tool_name}")

# ═══════════════════════════════════════════════════════════════
# CTF / FORENSICS / FILE ANALYSIS
# ═══════════════════════════════════════════════════════════════

_FORBIDDEN_MCP_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm")
_FORBIDDEN_MCP_NAMES = frozenset({"schedules.json"})


def _get_mcp_tenant_storage_roots(org_id: str, ws_id: str) -> tuple[Path, tuple[Path, Path, Path]]:
    """Compute tenant-exclusive uploads/reports/evidence partition paths without creating directories."""
    from app.api.upload_api import UPLOADS_DIR
    from app.services.ctf_logger import _DEFAULT_EVIDENCE_ROOT
    from app.services.ghidra_headless_service import _tenant_partition_path
    from app.services.report_generator import REPORTS_DIR

    def _pure_root(env_name: str, default_val: str | Path) -> Path:
        raw = os.environ.get(env_name, "").strip()
        return Path(os.path.abspath(raw) if raw else os.path.abspath(str(default_val))).resolve()

    uploads_root = _pure_root("AEGISCORE_UPLOADS_DIR", UPLOADS_DIR)
    reports_root = _pure_root("AEGISCORE_REPORTS_DIR", REPORTS_DIR)
    evidence_root = _pure_root("AEGISCORE_EVIDENCE_LOG_DIR", _DEFAULT_EVIDENCE_ROOT)

    own_uploads = _tenant_partition_path(uploads_root, org_id, ws_id)
    own_reports = _tenant_partition_path(reports_root, org_id, ws_id)
    own_evidence = _tenant_partition_path(evidence_root, org_id, ws_id)
    return own_uploads, (own_uploads, own_reports, own_evidence)


def _is_forbidden_mcp_filename(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low:
        return False
    if low == ".env" or low.startswith(".env."):
        return True
    if low in _FORBIDDEN_MCP_NAMES:
        return True
    if any(low.endswith(ext) for ext in _FORBIDDEN_MCP_SUFFIXES):
        return True
    return False


def _resolve_mcp_tenant_path(
    raw_path: str,
    *,
    allow_dir: bool = False,
    default_to_uploads: bool = False,
) -> str:
    """Validate and resolve an MCP file/directory path strictly within active tenant storage."""
    from app.core.paths import SafePathError, check_operation

    org_id, ws_id = _resolve_mcp_tenant_scope()
    own_uploads, tenant_roots = _get_mcp_tenant_storage_roots(org_id, ws_id)

    text = (raw_path or "").strip()
    if not text or text == ".":
        if not default_to_uploads:
            raise PermissionError("CROSS_TENANT_DENIED: Path must reside inside active tenant storage")
        candidate_raw = str(own_uploads)
    else:
        raw_obj = Path(text).expanduser()
        if ".." in raw_obj.parts:
            raise PermissionError("CROSS_TENANT_DENIED: Path traversal is not allowed")
        if _is_forbidden_mcp_filename(raw_obj.name):
            raise PermissionError(f"CROSS_TENANT_DENIED: Access to protected store '{raw_obj.name}' is denied")
        candidate_raw = text

    op = "search" if allow_dir else "read"
    cand_path = Path(candidate_raw).expanduser()

    matched: Optional[Path] = None
    if cand_path.is_absolute():
        for root in tenant_roots:
            try:
                resolved = check_operation(candidate_raw, op, root=root)
                if resolved.is_relative_to(root):
                    matched = resolved
                    break
            except SafePathError:
                continue
    else:
        for root in tenant_roots:
            joined = root / cand_path
            if joined.exists() or joined.is_symlink():
                try:
                    resolved = check_operation(str(joined), op, root=root)
                except SafePathError as e:
                    raise PermissionError(
                        f"CROSS_TENANT_DENIED: Path '{raw_path}' escapes active tenant storage: {e}"
                    ) from e
                if resolved.is_relative_to(root):
                    matched = resolved
                    break
        if matched is None:
            try:
                resolved = check_operation(candidate_raw, op, root=own_uploads)
            except SafePathError as e:
                raise PermissionError(
                    f"CROSS_TENANT_DENIED: Path '{raw_path}' escapes active tenant storage: {e}"
                ) from e
            if resolved.is_relative_to(own_uploads):
                matched = resolved

    if matched is None:
        raise PermissionError(
            f"CROSS_TENANT_DENIED: Path '{raw_path}' escapes active tenant uploads/reports/evidence storage"
        )
    if _is_forbidden_mcp_filename(matched.name):
        raise PermissionError(f"CROSS_TENANT_DENIED: Access to protected store '{matched.name}' is denied")
    if not allow_dir and matched.exists() and not matched.is_file():
        raise PermissionError("CROSS_TENANT_DENIED: Expected a regular file inside tenant storage")
    return str(matched)


@mcp.tool
async def run_tshark(pcap_path: str, display_filter: str = "", fields: str = ""):
    """Analyze a pcap/pcapng file with tshark. Optionally filter and extract fields.
    Examples:
      - List all packets: run_tshark('/path/to/file.pcap')
      - Filter NTLM: run_tshark('/path/to/file.pcap', display_filter='ntlmssp')
      - Extract HTTP: run_tshark('/path/to/file.pcap', display_filter='http')
      - Extract specific fields: run_tshark('/path/file.pcap', fields='frame.number,ip.src,ip.dst')
    """
    safe_pcap = _resolve_mcp_tenant_path(pcap_path, allow_dir=False)
    if not shutil.which("tshark"):
        return "[!] tshark not installed. Install with: sudo apt install tshark"
    cmd = ["tshark", "-r", safe_pcap]
    if display_filter:
        cmd += ["-Y", display_filter]
    if fields:
        cmd += ["-T", "fields", "-e", fields.replace(",", " -e ").strip()]
    return await run_tool("tshark", cmd, timeout=60)

@mcp.tool
async def run_find(path: str, pattern: str = "", type: str = ""):
    """Find files matching a pattern in a tenant-isolated directory."""
    safe_path = _resolve_mcp_tenant_path(path, allow_dir=True, default_to_uploads=True)
    cmd = ["find", safe_path]
    if type:
        cmd += ["-type", type]
    if pattern:
        cmd += ["-name", pattern]
    return await run_tool("find", cmd, timeout=30)

@mcp.tool
async def run_file(filepath: str):
    """Identify the type of a file (ELF, pcap, image, text, archive, etc.) inside tenant storage."""
    safe_path = _resolve_mcp_tenant_path(filepath, allow_dir=False)
    return await run_tool("file", ["file", safe_path], timeout=10)

@mcp.tool
async def run_ls(path: str = "."):
    """List files in a tenant-isolated directory. Shows permissions, size, and name."""
    safe_path = _resolve_mcp_tenant_path(path, allow_dir=True, default_to_uploads=True)
    return await run_tool("ls", ["ls", "-la", safe_path], timeout=10)

@mcp.tool
async def run_cat(filepath: str):
    """Read the contents of a text file inside tenant storage. For binary files, use run_strings instead."""
    safe_path = _resolve_mcp_tenant_path(filepath, allow_dir=False)
    return await run_tool("cat", ["cat", safe_path], timeout=10)

@mcp.tool
async def run_head(filepath: str, lines: int = 20):
    """Read the first N lines of a file inside tenant storage."""
    safe_path = _resolve_mcp_tenant_path(filepath, allow_dir=False)
    safe_lines = max(1, min(int(lines), 10000))
    return await run_tool("head", ["head", "-n", str(safe_lines), safe_path], timeout=10)

@mcp.tool
async def run_grep(pattern: str, filepath: str):
    """Search for a pattern inside a file within tenant storage using grep."""
    safe_path = _resolve_mcp_tenant_path(filepath, allow_dir=False)
    if str(pattern or "").startswith("-"):
        raise PermissionError("INVALID_PATTERN: grep pattern cannot start with '-'")
    return await run_tool("grep", ["grep", "-i", pattern, safe_path], timeout=10)

# ── CVE Intelligence MCP Tools ──

@mcp.tool
async def fetch_cve_feed(hours: int = 24, severity: str = "HIGH,CRITICAL"):
    """Fetch latest CVEs from NVD database. Filters by severity (HIGH,CRITICAL,MEDIUM,LOW,ALL) and recency (hours)."""
    from app.services.cve_intel import CVEIntelligenceManager
    mgr = CVEIntelligenceManager()
    return mgr.fetch_latest_cves(hours=hours, severity_filter=severity)

@mcp.tool
async def analyze_cve(cve_id: str):
    """Analyze a specific CVE for exploitability scoring, attack vector, and threat intelligence."""
    from app.services.cve_intel import CVEIntelligenceManager
    mgr = CVEIntelligenceManager()
    return mgr.analyze_cve_exploitability(cve_id)

@mcp.tool
async def search_cve_exploits(cve_id: str):
    """Search for public exploits and PoCs for a CVE from GitHub, Exploit-DB, and Metasploit."""
    from app.services.cve_intel import CVEIntelligenceManager
    mgr = CVEIntelligenceManager()
    return mgr.search_existing_exploits(cve_id)

# ── Browser Agent MCP Tools (strictly tenant-partitioned) ──

async def _get_tenant_browser_instance():
    from app.services.browser_agent import browser_manager
    org_id, ws_id = _resolve_mcp_tenant_scope()
    return await browser_manager.get_or_create(organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def browser_navigate(url: str, timeout: int = 30000):
    """Open a URL in the tenant-isolated headless browser and wait for page load. Returns URL, title, status code."""
    inst = await _get_tenant_browser_instance()
    return await inst.goto(url, timeout=timeout)

@mcp.tool
async def browser_screenshot(full_page: bool = True):
    """Take a screenshot of the current tenant-isolated browser page. Returns base64-encoded PNG."""
    inst = await _get_tenant_browser_instance()
    return await inst.screenshot(full_page=full_page)

@mcp.tool
async def browser_get_source(max_length: int = 30000):
    """Get the full HTML source of the current tenant-isolated browser page."""
    inst = await _get_tenant_browser_instance()
    return await inst.get_page_source(max_length=max_length)

@mcp.tool
async def browser_click(selector: str):
    """Click an element on the page using a CSS selector."""
    inst = await _get_tenant_browser_instance()
    return await inst.click(selector)

@mcp.tool
async def browser_type(selector: str, text: str):
    """Type text into an input field identified by CSS selector."""
    inst = await _get_tenant_browser_instance()
    return await inst.type_text(selector, text)

@mcp.tool
async def browser_extract_links():
    """Extract all links (href attributes) from the current page."""
    inst = await _get_tenant_browser_instance()
    return await inst.extract_links()

@mcp.tool
async def browser_extract_forms():
    """Extract all HTML forms with their input fields from the current page."""
    inst = await _get_tenant_browser_instance()
    return await inst.extract_forms()

@mcp.tool
async def browser_execute_js(script: str):
    """Execute JavaScript in the tenant-isolated browser context and return the result."""
    inst = await _get_tenant_browser_instance()
    return await inst.execute_js(script)

@mcp.tool
async def browser_list_tabs():
    """List all open browser tabs for the active tenant with their URLs and active status."""
    inst = await _get_tenant_browser_instance()
    return inst.list_tabs()

@mcp.tool
async def browser_new_tab(url: str = ""):
    """Open a new browser tab for the active tenant, optionally navigating to a URL."""
    inst = await _get_tenant_browser_instance()
    return await inst.new_tab(url or None)

@mcp.tool
async def browser_switch_tab(tab_id: str):
    """Switch to a specific browser tab by ID (e.g. tab_1, tab_2) within the active tenant."""
    inst = await _get_tenant_browser_instance()
    return await inst.switch_tab(tab_id)

@mcp.tool
async def browser_close():
    """Close the headless browser instances owned by the active tenant."""
    from app.services.browser_agent import browser_manager
    org_id, ws_id = _resolve_mcp_tenant_scope()
    await browser_manager.close_tenant(organization_id=org_id, workspace_id=ws_id)
    return {"success": True}

# ── Notes / Wiki MCP Tools ──

def _require_mcp_notes_scope() -> tuple[str, str]:
    from app.services.notes_service import _resolve_notes_scope
    return _resolve_notes_scope()


@mcp.tool
async def notes_create(title: str, content: str, category: str = "general", tags: str = ""):
    """Create a tenant-isolated persistent note with title, content, category (general/findings/methodology/questions/plan/wiki), and optional comma-separated tags. Wiki notes are synced to tenant markdown files."""
    from app.services.notes_service import create_note
    org_id, ws_id = _require_mcp_notes_scope()
    tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []
    return create_note(title, content, category, tag_list, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def notes_get(note_id: str):
    """Retrieve a note by its ID within the active tenant workspace."""
    from app.services.notes_service import get_note
    org_id, ws_id = _require_mcp_notes_scope()
    return get_note(note_id, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def notes_list(category: str = "", tags: str = "", search: str = "", include_content: bool = False):
    """List notes within the active tenant workspace, optionally filtered by category, comma-separated tags, or text search."""
    from app.services.notes_service import list_notes
    org_id, ws_id = _require_mcp_notes_scope()
    cat = category if category else None
    tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else None
    s = search if search else None
    return list_notes(cat, tag_list, s, include_content, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def notes_update(note_id: str, title: str = "", content: str = "", tags: str = ""):
    """Update a note's title, content, and/or tags within the active tenant workspace. Leave a field empty to keep its current value."""
    from app.services.notes_service import update_note
    org_id, ws_id = _require_mcp_notes_scope()
    t = title if title else None
    c = content if content else None
    tg = [x.strip() for x in tags.split(",") if x.strip()] if tags else None
    return update_note(note_id, t, c, tg, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def notes_delete(note_id: str):
    """Delete a note by its ID within the active tenant workspace. Wiki notes also remove the synced tenant markdown file."""
    from app.services.notes_service import delete_note
    org_id, ws_id = _require_mcp_notes_scope()
    return delete_note(note_id, organization_id=org_id, workspace_id=ws_id)

# ── AI Exploit Generator MCP Tools ──

@mcp.tool
async def generate_exploit(cve_id: str, target_host: str = "127.0.0.1", target_port: int = 80, cve_description: str = "", cvss_score: float = 0.0, severity: str = "UNKNOWN"):
    """Generate a working exploit script for a CVE. Provide CVE ID, target host/port, and optionally the CVE description, CVSS score, and severity. Returns ready-to-run Python exploit code with usage instructions."""
    from app.services.exploit_generator import AIExploitGenerator
    from app.services.cve_intel import CVEIntelligenceManager

    cve_data = {"cve_id": cve_id}
    if cve_description:
        cve_data["description"] = cve_description
    if cvss_score:
        cve_data["cvss_score"] = cvss_score
    if severity:
        cve_data["severity"] = severity

    # Try to enrich with live CVE data
    try:
        mgr = CVEIntelligenceManager()
        analysis = mgr.analyze_cve_exploitability(cve_id)
        if analysis.get("success"):
            cve_data["description"] = analysis.get("vulnerability_details", {}).get("description", cve_description)
            cve_data["cvss_score"] = analysis.get("cvss_score", cvss_score)
            cve_data["severity"] = analysis.get("severity", severity)
            cve_data["affected_software"] = analysis.get("vulnerability_details", {})
    except Exception:
        pass

    target_info = {"host": target_host, "port": target_port}
    gen = AIExploitGenerator()
    return gen.generate_exploit_from_cve(cve_data, target_info)

# ── Bug Bounty Workflow MCP Tools ──

@mcp.tool
async def run_bug_bounty_scan(target: str, phases: str = ""):
    """Run a full or partial bug bounty scan against a target URL or hostname. Phases (comma-separated): recon,http,content,param,vuln,osint. Default all phases."""
    from app.services.bug_bounty import run_bug_bounty_scan as bb_run, parse_bb_phases
    phase_list = parse_bb_phases(phases)
    result = await bb_run(target, phase_list)
    return json.dumps(result, indent=2)

@mcp.tool
async def run_bug_bounty_phase(target: str, phase: str = "recon"):
    """Run a single bug bounty phase. Valid phases: recon, http, content, param, vuln, osint."""
    from app.services.bug_bounty import run_bug_bounty_scan as bb_run, parse_bb_phases
    phase_list = parse_bb_phases(phase)
    result = await bb_run(target, phase_list)
    return json.dumps(result, indent=2)

@mcp.tool
async def get_bug_bounty_phases():
    """List all available bug bounty phases with descriptions and recommended tools."""
    from app.services.bug_bounty import BB_PHASES
    return json.dumps(BB_PHASES, indent=2)

@mcp.tool
async def get_bug_bounty_summary(target: str):
    """Get a summary of phases completed for a bug bounty target."""
    from app.services.bug_bounty import BugBountyWorkflowManager
    mgr = BugBountyWorkflowManager(target)
    return json.dumps(mgr.get_summary(), indent=2)

# ── CTF Workflow MCP Tools ──

@mcp.tool
async def run_ctf_workflow(goal: str, target: str = "", category: str = ""):
    """Run a CTF solving workflow. Detects category from goal if not specified. Returns step-by-step methodology, tool recommendations, and runs initial recon."""
    from app.services.ctf_workflow import run_ctf_workflow as ctf_run
    result = await ctf_run(goal, target, category)
    return json.dumps(result, indent=2)

@mcp.tool
async def get_ctf_category(category: str):
    """Get detailed methodology and checklist for a CTF category. Categories: web, pwn, rev, crypto, forensics, misc, osint."""
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    info = mgr.get_workflow(category)
    return json.dumps(info, indent=2) if isinstance(info, dict) else info

@mcp.tool
async def get_ctf_hint(category: str, step: int = 0):
    """Get a step-by-step hint for solving a CTF challenge in a specific category."""
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    return mgr.get_hint(category, step)

@mcp.tool
async def list_ctf_categories():
    """List all available CTF challenge categories with descriptions."""
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    return json.dumps(mgr.list_categories(), indent=2)


# ── Phase 6: Specialized Security Suites ──

# ── Cloud Security Suite (#10) MCP Tools ──

@mcp.tool
async def run_cloud_audit(tool: str = "", target: str = "", flags: str = ""):
    """Run a cloud security tool against a target. Tools: prowler, scoutsuite, pacu, checkov, trivy, kube-hunter, cloudmapper. Omitting tool lists available tools and their install status."""
    from app.services.cloud_security import run_cloud_audit as _run, CloudSecurityManager
    if not tool:
        mgr = CloudSecurityManager()
        return json.dumps(mgr.get_available(), indent=2)
    return await _run(tool, target, flags)

@mcp.tool
async def check_cloud_tool(tool_name: str):
    """Check if a cloud security tool is installed and get its install command. Tools: prowler, scoutsuite, pacu, checkov, trivy, kube-hunter, cloudmapper."""
    from app.services.cloud_security import CloudSecurityManager
    mgr = CloudSecurityManager()
    return json.dumps(mgr.check_tool(tool_name), indent=2)

@mcp.tool
async def detect_cloud_provider(target: str):
    """Detect the cloud provider from a target URL or hostname. Returns one of: aws, azure, gcp, digitalocean, kubernetes, or unknown."""
    from app.services.cloud_security import detect_cloud_provider as _detect
    return json.dumps({"target": target, "provider": _detect(target)}, indent=2)

@mcp.tool
async def list_cloud_tools():
    """List all available cloud security tools with descriptions and install status."""
    from app.services.cloud_security import CloudSecurityManager
    mgr = CloudSecurityManager()
    return json.dumps(mgr.get_available(), indent=2)

# ── API Security Testing (#11) MCP Tools ──

@mcp.tool
async def run_api_discovery(target_url: str):
    """Discover API endpoints, swagger/openapi docs, and GraphQL schemas on a target URL."""
    from app.services.api_security import run_api_discovery
    return await run_api_discovery(target_url)

@mcp.tool
async def run_api_auth_test(target_url: str):
    """Test API authentication mechanisms — check for missing auth, bearer token bypasses, and JWT misconfigurations."""
    from app.services.api_security import run_api_auth_test
    return await run_api_auth_test(target_url)

@mcp.tool
async def run_api_fuzz(target_url: str):
    """Fuzz API endpoints with various HTTP methods and SQLi payloads to find injection vulnerabilities."""
    from app.services.api_security import run_api_fuzz
    return await run_api_fuzz(target_url)

@mcp.tool
async def run_graphql_scan(target_url: str):
    """Scan a GraphQL endpoint for introspection leaks and schema exposure."""
    from app.services.api_security import run_graphql_scan
    return await run_graphql_scan(target_url)

# ── OSINT Suite (#12) MCP Tools ──

@mcp.tool
async def run_osint_lookup(source: str, query: str):
    """Run an OSINT lookup against a single source. Sources: shodan, censys, hibp, crtsh, hunterio, builtwith. Query is the domain, IP, or email to search."""
    from app.services.osint_suite import run_osint_lookup
    return await run_osint_lookup(source, query)

@mcp.tool
async def run_osint_full(domain: str):
    """Run a comprehensive OSINT sweep on a domain — certificate transparency (subdomains) plus instructions for Shodan, Censys, HIBP, Hunter.io, and BuiltWith."""
    from app.services.osint_suite import run_osint_full
    return await run_osint_full(domain)

@mcp.tool
async def check_osint_source(source: str):
    """Check if an OSINT source CLI tool is available. Sources: shodan, censys, hibp, crtsh, hunterio, builtwith."""
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    return json.dumps(mgr.check_source(source), indent=2)

@mcp.tool
async def list_osint_sources():
    """List all available OSINT sources with descriptions and availability."""
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    return json.dumps({name: mgr.check_source(name) for name in ["shodan", "censys", "hibp", "crtsh", "hunterio", "builtwith"]}, indent=2)

@mcp.tool
async def run_crtsh_subdomains(domain: str):
    """Discover subdomains for a domain using Certificate Transparency logs (crt.sh). Best first step for OSINT recon."""
    from app.core.url_policy import fetch_with_policy, SSRFError
    url = f"https://crt.sh/?q={domain}&output=json"
    try:
        resp = await fetch_with_policy(url)
    except SSRFError as e:
        return f"[POLICY] crt.sh lookup blocked by SSRF policy: {e}"
    return resp.get("body", "") if isinstance(resp, dict) else str(resp)

# ── File Upload Testing (#13) MCP Tools ──

@mcp.tool
async def run_file_upload_test(target_url: str, field_name: str = "file"):
    """Test file upload functionality for unrestricted upload vulnerabilities. Sends PHP/web shell payloads with various bypass techniques. field_name is the form field name (default: 'file')."""
    from app.services.file_upload_test import run_file_upload_test
    return await run_file_upload_test(target_url, field_name)

@mcp.tool
async def prepare_upload_payloads():
    """Create PHP web shell test files in /tmp for use in upload testing."""
    from app.services.file_upload_test import prepare_upload_test_files
    return await prepare_upload_test_files()

@mcp.tool
async def list_upload_bypasses():
    """List all file upload bypass techniques with descriptions and example payloads."""
    from app.services.file_upload_test import BYPASS_TECHNIQUES
    return json.dumps(BYPASS_TECHNIQUES, indent=2)


# ── Phase 7: Post-Exploitation & Advanced Payloads Suite ──

# ── Linux Privilege Escalation (#14) MCP Tools ──

@mcp.tool
async def run_linux_pe_suid():
    """Scan for SUID/SGID binaries on a Linux system and identify GTFOBins-exploitable entries."""
    from app.services.linux_pe import run_linux_pe_suid
    return await run_linux_pe_suid()

@mcp.tool
async def run_linux_pe_kernel():
    """Check Linux kernel version, OS release, and architecture for known privilege escalation exploits."""
    from app.services.linux_pe import run_linux_pe_kernel
    return await run_linux_pe_kernel()

@mcp.tool
async def run_linux_pe_cron():
    """Inspect cron jobs, anacron, and scheduled tasks on a Linux system for writable script exploitation."""
    from app.services.linux_pe import run_linux_pe_cron
    return await run_linux_pe_cron()

@mcp.tool
async def run_linux_pe_full(target_ip: str = "127.0.0.1"):
    """Run a comprehensive Linux privilege escalation scan — SUID, kernel, cron, capabilities, and writable files."""
    from app.services.linux_pe import run_linux_pe_full
    return await run_linux_pe_full(target_ip)

# ── Windows Privilege Escalation (#15) MCP Tools ──

@mcp.tool
async def run_windows_pe_services():
    """Enumerate Windows services for privilege escalation vectors — unquoted paths, weak permissions, writable binaries."""
    from app.services.windows_pe import run_windows_pe_services
    return await run_windows_pe_services()

@mcp.tool
async def run_windows_pe_registry():
    """Check Windows registry for privilege escalation — AutoRun, AlwaysInstallElevated, Winlogon, service entries."""
    from app.services.windows_pe import run_windows_pe_registry
    return await run_windows_pe_registry()

@mcp.tool
async def run_windows_pe_tokens():
    """Inspect Windows token privileges — SeImpersonate, SeAssignPrimaryToken, SeDebug, and group memberships."""
    from app.services.windows_pe import run_windows_pe_tokens
    return await run_windows_pe_tokens()

@mcp.tool
async def run_windows_privesc_checklist():
    """Get a comprehensive Windows privilege escalation checklist with commands for each technique."""
    from app.services.windows_pe import run_windows_privesc_checklist
    return await run_windows_privesc_checklist()

# ── Payload Generation & Encoding (#16) MCP Tools ──

@mcp.tool
async def generate_payload(lhost: str, lport: int, platform: str = "linux", format: str = "elf", payload_type: str = "reverse_shell", encoder: str = ""):
    """Generate a binary payload using msfvenom. Platform: linux/windows/python/php/asp. Format: elf/exe/py/pl/php/asp/ps1. Encoder: x64/zutto_dekiru, x86/shikata_ga_nai, x64/xor."""
    from app.services.payload_gen import generate_payload
    return await generate_payload(lhost, lport, platform, format, payload_type, encoder)

@mcp.tool
async def generate_reverse_shell_code(lhost: str, lport: int, lang: str = "python"):
    """Generate a reverse shell script in Python, Bash, PHP, Perl, or PowerShell. No compilation needed — copy and paste to target."""
    from app.services.payload_gen import generate_reverse_shell_code
    return await generate_reverse_shell_code(lhost, lport, lang)

@mcp.tool
async def generate_web_shell(lang: str = "php"):
    """Generate a web shell in PHP, ASP, ASPX, or JSP. Deploy to web-accessible directory, then access with ?cmd=<command>."""
    from app.services.payload_gen import generate_web_shell
    return await generate_web_shell(lang)

@mcp.tool
async def list_payload_types():
    """List all available payload types with descriptions and supported output formats."""
    from app.services.payload_gen import list_payload_types
    return list_payload_types()

@mcp.tool
async def list_encoders():
    """List all available msfvenom encoders with descriptions and architecture compatibility."""
    from app.services.payload_gen import list_encoders
    return list_encoders()

# ── Pivoting & Tunneling (#17) MCP Tools ──

@mcp.tool
async def run_pivot_setup(tool: str, jump_host: str, target_net: str = "", local_port: int = 1080, username: str = "root"):
    """Set up a network pivot tunnel. Tools: ssh, chisel, socat, proxychains, sshuttle, ngrok, ncat, rpivot. Jump_host is the compromised host, target_net is the destination network."""
    from app.services.pivoting import run_pivot_setup
    return await run_pivot_setup(tool, jump_host, target_net, local_port, username)

@mcp.tool
async def run_pivot_strategy(scenario: str):
    """Get a pivoting strategy for a given scenario. Scenarios: direct, double_hop, restricted_egress, no_ssh, windows_jump."""
    from app.services.pivoting import run_pivot_strategy
    return await run_pivot_strategy(scenario)

@mcp.tool
async def list_pivot_tools():
    """List all available pivoting and tunneling tools with descriptions and install status."""
    from app.services.pivoting import list_pivot_tools
    return list_pivot_tools()


# ── Phase 8: Automation, Reporting & Collaboration Suite ──

# ── Vulnerability Aggregator (#18) MCP Tools ──

@mcp.tool
async def aggregate_findings(text: str, source: str, target: str = ""):
    """Parse raw tool output text and extract structured vulnerability findings. Auto-classifies by severity (critical/high/medium/low/info) and category (SQLi, XSS, RCE, etc.)."""
    from app.services.vuln_aggregator import aggregate_findings
    return await aggregate_findings(text, source, target)

@mcp.tool
async def normalize_tool_output(tool: str, output: str, target: str = ""):
    """Normalize output from a specific tool (nmap, nikto, nuclei) into structured findings with severity scoring."""
    from app.services.vuln_aggregator import normalize_tool_output
    return await normalize_tool_output(tool, output, target)

@mcp.tool
async def get_finding_summary(findings_json: str = "[]"):
    """Get a summary of findings including severity counts and category breakdowns from a JSON array of finding objects."""
    from app.services.vuln_aggregator import get_finding_summary
    return await get_finding_summary(findings_json)

# ── Report Generation (#19) MCP Tools ──

@mcp.tool
async def generate_report(findings_json: str = "[]", title: str = "Security Assessment Report", fmt: str = "md"):
    """Generate a tenant-isolated security assessment report from findings JSON. Formats: md (Markdown), html."""
    from app.services.report_generator import _resolve_reports_scope, generate_report
    org_id, ws_id = _resolve_reports_scope()
    return await generate_report(findings_json, title, fmt, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def generate_evidence_report(evidence_log_path: str = ""):
    """Generate a report from the active tenant workspace's isolated evidence log."""
    from app.services import ctf_logger
    from app.services.report_generator import generate_evidence_report
    org_id, ws_id = ctf_logger._resolve_evidence_scope()
    return await generate_evidence_report(
        evidence_log_path,
        organization_id=org_id,
        workspace_id=ws_id,
    )

@mcp.tool
async def list_reports():
    """List generated reports strictly for the active tenant workspace."""
    from app.services.report_generator import _resolve_reports_scope, list_reports
    org_id, ws_id = _resolve_reports_scope()
    return list_reports(organization_id=org_id, workspace_id=ws_id)

# ── Workflow Automation & Scheduling (#20) MCP Tools ──

@mcp.tool
async def run_workflow(workflow_name: str, target: str = ""):
    """Run a predefined workflow. Workflows: full_recon (subfinder+httpx+nmap+gobuster), web_vuln_scan (httpx+waf+nuclei+nikto), full_pentest (recon+vuln+exploit), linux_pe (suid+kernel+cron)."""
    from app.services.automation_engine import run_workflow
    return await run_workflow(workflow_name, target)

@mcp.tool
async def list_workflows():
    """List all available automation workflows with descriptions and step details."""
    from app.services.automation_engine import list_workflows
    return list_workflows()

@mcp.tool
async def create_workflow(name: str, description: str, steps_json: str):
    """Create a custom workflow. steps_json: JSON array of step objects with name, tool, params, and optional depends_on fields."""
    from app.services.automation_engine import create_workflow
    return create_workflow(name, description, steps_json)

@mcp.tool
async def schedule_task(name: str, workflow: str, schedule: str = "manual", target: str = ""):
    """Schedule a workflow for periodic or one-off execution. Schedule options: manual, hourly, daily, weekly."""
    from app.services.automation_engine import schedule_task
    return schedule_task(name, workflow, schedule, target)

@mcp.tool
async def list_scheduled_tasks():
    """List all scheduled tasks with their status, workflow, and schedule."""
    from app.services.automation_engine import list_scheduled_tasks
    return list_scheduled_tasks()

@mcp.tool
async def remove_scheduled_task(task_id: str):
    """Remove a scheduled task by its ID."""
    from app.services.automation_engine import remove_scheduled_task
    return remove_scheduled_task(task_id)

# ── Multi-Agent Collaboration & Sharing (#21) MCP Tools ──

def _require_mcp_collaboration_scope() -> tuple[str, str]:
    from app.services.collaboration import _resolve_collaboration_scope
    return _resolve_collaboration_scope()


@mcp.tool
async def share_finding(title: str, content: str, source: str = "manual", tags: str = "", severity: str = "info"):
    """Share a finding across agents within the active tenant workspace. Tags are comma-separated."""
    from app.services.collaboration import share_finding
    org_id, ws_id = _require_mcp_collaboration_scope()
    return share_finding(title, content, source, tags, severity, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def get_shared_findings(tag: str = "", severity: str = "", source: str = ""):
    """Retrieve shared findings within the active tenant workspace, optionally filtered by tag, severity, or source."""
    from app.services.collaboration import get_shared_findings
    org_id, ws_id = _require_mcp_collaboration_scope()
    return get_shared_findings(tag, severity, source, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def get_shared_finding(finding_id: str):
    """Get a specific shared finding by its ID within the active tenant workspace."""
    from app.services.collaboration import get_shared_finding
    org_id, ws_id = _require_mcp_collaboration_scope()
    return get_shared_finding(finding_id, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def update_shared_finding(finding_id: str, title: str = "", content: str = "", severity: str = ""):
    """Update a shared finding's title, content, and/or severity within the active tenant workspace. Empty fields keep current values."""
    from app.services.collaboration import update_shared_finding
    org_id, ws_id = _require_mcp_collaboration_scope()
    return update_shared_finding(finding_id, title, content, severity, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def delete_shared_finding(finding_id: str):
    """Delete a shared finding by its ID within the active tenant workspace."""
    from app.services.collaboration import delete_shared_finding
    org_id, ws_id = _require_mcp_collaboration_scope()
    return delete_shared_finding(finding_id, organization_id=org_id, workspace_id=ws_id)

@mcp.tool
async def get_collaboration_stats():
    """Get statistics about shared findings within the active tenant workspace."""
    from app.services.collaboration import get_collaboration_stats
    org_id, ws_id = _require_mcp_collaboration_scope()
    return get_collaboration_stats(organization_id=org_id, workspace_id=ws_id)


# ── Advanced Decision Engine Pro MCP Tools ──

@mcp.tool
async def detect_technologies(text: str):
    """Detect technologies (web servers, CMS, databases, clouds, etc.) from scan output text or headers. Returns list of technology names with categories."""
    from app.services.decision_engine_pro import detect_technologies as _detect
    return _detect(text)

@mcp.tool
async def list_technology_signatures():
    """List all technology detection signatures used by the decision engine. Includes patterns for Apache, Nginx, WordPress, AWS, etc."""
    from app.services.decision_engine_pro import list_technology_signatures
    return list_technology_signatures()

@mcp.tool
async def optimize_parameters(tool: str, target_type: str = "default", extra_context: str = ""):
    """Get optimized command-line parameters for a security tool based on target type. Supports nmap, gobuster, ffuf, nuclei, sqlmap, hydra, nikto, wpscan, enum4linux, netexec, metasploit, whatweb, katana and more."""
    from app.services.decision_engine_pro import optimize_parameters as _optimize
    return _optimize(tool, target_type, extra_context)

@mcp.tool
async def list_parameter_presets():
    """List all tool parameter presets available for optimization. Returns tool names and their supported target types."""
    from app.services.decision_engine_pro import list_parameter_presets
    return list_parameter_presets()

@mcp.tool
async def build_attack_chain(target_type: str = "web_server"):
    """Build a probability-scored attack chain for a given target type. Each step includes tool, description, dependencies, and success probability. Supports: web_server, api, windows_host, linux_host, ctf_challenge, cloud_service, container."""
    from app.services.decision_engine_pro import build_attack_chain
    return build_attack_chain(target_type)

@mcp.tool
async def list_attack_chains():
    """List all available attack chain templates and their phases."""
    from app.services.decision_engine_pro import list_attack_chains
    return list_attack_chains()

@mcp.tool
async def build_profile_from_scan(scan_output: str, target: str = ""):
    """Build a target profile from raw scan output text. Detects technologies, classifies target type, and scores type likelihoods. Useful after running nmap/whatweb to auto-classify the target."""
    from app.services.decision_engine_pro import build_profile_from_scan
    return build_profile_from_scan(scan_output, target)

@mcp.tool
async def available_target_types():
    """List available target types for attack chain generation with human-readable labels."""
    from app.services.decision_engine_pro import available_target_types
    return available_target_types()


# ── Phase 9: AD, Container, Wireless & Integration Suite ──

# ── Active Directory & Kerberos (#22) MCP Tools ──

@mcp.tool
async def run_ad_enum(domain: str, dc_ip: str, username: str = "", password: str = ""):
    """Enumerate Active Directory via LDAP, Kerberos, and SMB. Discovers users, groups, computers, and service accounts."""
    from app.services.ad_security import run_ad_enum
    return await run_ad_enum(domain, dc_ip, username, password)

@mcp.tool
async def run_ad_attack(domain: str, dc_ip: str, vector: str, username: str = "", password: str = ""):
    """Run an Active Directory attack vector. Vectors: asrep_roast, kerberoast, golden_ticket, silver_ticket, dcsync, pass_the_hash, pass_the_ticket, ldap_enum, bloodhound."""
    from app.services.ad_security import run_ad_attack
    return await run_ad_attack(domain, dc_ip, vector, username, password)

@mcp.tool
async def list_ad_vectors():
    """List all Active Directory attack vectors with descriptions, tools, and requirements."""
    from app.services.ad_security import list_ad_vectors
    return list_ad_vectors()

@mcp.tool
async def run_bloodhound_enum(domain: str, dc_ip: str, username: str, password: str):
    """Run BloodHound Python collector to enumerate AD relationships. Requires domain admin credentials."""
    from app.services.ad_security import run_bloodhound_enum
    return await run_bloodhound_enum(domain, dc_ip, username, password)

# ── Container & Kubernetes Security (#23) MCP Tools ──

@mcp.tool
async def run_container_enum(target_context: str = ""):
    """Enumerate Docker and Kubernetes environments — pods, nodes, secrets, images, service accounts."""
    from app.services.container_security import run_container_enum
    return await run_container_enum(target_context)

@mcp.tool
async def run_docker_escape_check():
    """Check for Docker container escape vectors — privileged mode, capabilities, socket mounts, host filesystem access."""
    from app.services.container_security import run_docker_escape_check
    return await run_docker_escape_check()

@mcp.tool
async def run_k8s_audit():
    """Audit Kubernetes cluster security — privileged pods, host network/PID, cluster-admin bindings, secrets exposure."""
    from app.services.container_security import run_k8s_audit
    return await run_k8s_audit()

@mcp.tool
async def list_container_escape_techniques():
    """List all Docker container escape techniques with detection commands and exploit steps."""
    from app.services.container_security import list_container_escape_techniques
    return list_container_escape_techniques()

@mcp.tool
async def list_container_tools():
    """List all container and Kubernetes security tools with descriptions and install status."""
    from app.services.container_security import list_container_tools
    return list_container_tools()

# ── Wireless & IoT Security (#24) MCP Tools ──

@mcp.tool
async def run_wifi_scan(interface: str = "wlan0"):
    """Scan for nearby WiFi networks — SSID, signal strength, channel, encryption type. May need root for full scan."""
    from app.services.wireless_iot import run_wifi_scan
    return await run_wifi_scan(interface)

@mcp.tool
async def run_bt_scan():
    """Scan for nearby Bluetooth devices. Discovers device names, MAC addresses, and classes."""
    from app.services.wireless_iot import run_bt_scan
    return await run_bt_scan()

@mcp.tool
async def run_firmware_analysis(filepath: str):
    """Analyze a firmware binary — extract filesystem, search for strings, identify architecture, detect signatures."""
    from app.services.wireless_iot import run_firmware_analysis
    return await run_firmware_analysis(filepath)

@mcp.tool
async def list_wireless_tools():
    """List all available wireless and firmware security tools with descriptions and install status."""
    from app.services.wireless_iot import list_wireless_tools
    return list_wireless_tools()

@mcp.tool
async def list_firmware_tools():
    """List all firmware analysis tools with descriptions and availability."""
    from app.services.wireless_iot import list_firmware_tools
    return list_firmware_tools()

# ── Final Integration Layer (#25) MCP Tools ──

@mcp.tool
async def run_full_assessment(target: str, focus: str = "web"):
    """Run a complete multi-phase security assessment. Focus options: web, network, full, ad, ctf. Returns a phased assessment plan with tool recommendations."""
    from app.services.orchestrator import run_full_assessment
    return await run_full_assessment(target, focus)

@mcp.tool
async def list_all_phases():
    """List all Phases 4-9 with tool counts, service counts, and descriptions."""
    from app.services.orchestrator import list_all_phases
    return list_all_phases()

@mcp.tool
async def get_phase_detail(phase_id: str):
    """Get detailed information about a phase (phase4 through phase9) — services, MCP tools, and capabilities."""
    from app.services.orchestrator import get_phase_detail
    return get_phase_detail(phase_id)

@mcp.tool
async def get_assessment_plan(target: str, focus: str = "web"):
    """Generate an assessment plan for a target with specified focus area. Returns phased plan with tool recommendations."""
    from app.services.orchestrator import get_assessment_plan
    return get_assessment_plan(target, focus)

@mcp.tool
async def list_participant_roles():
    """List all participant roles in the assessment team (recon, vuln_scan, exploit, post_exploit, cloud, osint) with their tools."""
    from app.services.orchestrator import list_participant_roles
    return list_participant_roles()


# ── Phase 3: Process Management MCP Tools ──

@mcp.tool
async def list_active_processes():
    """List registered active processes strictly within the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import list_active_processes
    procs = list_active_processes(organization_id=org_id, workspace_id=ws_id)
    return json.dumps(procs, indent=2)

@mcp.tool
async def get_process_status(pid: int):
    """Get detailed status of a specific process owned by the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import get_process_status
    result = get_process_status(pid, organization_id=org_id, workspace_id=ws_id)
    return json.dumps(result, indent=2) if result else f"Process {pid} not found"

@mcp.tool
async def terminate_process(pid: int):
    """Terminate a running process owned by the active tenant (SIGTERM -> SIGKILL)."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import terminate_process
    return json.dumps(terminate_process(pid, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def pause_process(pid: int):
    """Pause a running process owned by the active tenant using SIGSTOP."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import pause_process
    return json.dumps(pause_process(pid, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def resume_process(pid: int):
    """Resume a paused process owned by the active tenant using SIGCONT."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import resume_process
    return json.dumps(resume_process(pid, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def get_process_dashboard():
    """Get the process management dashboard strictly for the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import get_dashboard
    return json.dumps(get_dashboard(organization_id=org_id, workspace_id=ws_id), indent=2)

# NOTE: MCP `execute_command_async` (arbitrary command execution) removed for security.

@mcp.tool
async def get_async_task_result(task_id: str):
    """Get the result of a previously submitted task owned by the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.process_manager_service import get_async_task_result
    result = get_async_task_result(task_id, organization_id=org_id, workspace_id=ws_id)
    return json.dumps(result, indent=2) if result else f"Task {task_id} not found or still pending"


# ── Phase 4: Strix Tools MCP Tools (strictly tenant-isolated) ──

@mcp.tool
async def run_strix_proxy_list_requests(filter_str: str = "", page: int = 1, page_size: int = 20):
    """List captured HTTP requests in the proxy for the active tenant. Filter by URL/host/method substring."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import proxy_list_requests
    return json.dumps(proxy_list_requests(filter_str or None, page, page_size, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_proxy_view_request(req_id: str, part: str = "request"):
    """View full details (headers + body) of a captured request or response owned by the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import proxy_view_request
    return json.dumps(proxy_view_request(req_id, part, organization_id=org_id, workspace_id=ws_id))

# NOTE: MCP `run_strix_proxy_send_request` / `run_strix_proxy_repeat_request`
# (SSRF surface) removed for security. Proxy replay is submitted through the
# authenticated Strix API instead.

@mcp.tool
async def run_strix_proxy_clear():
    """Clear all captured proxy requests from memory for the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import proxy_clear_requests
    return json.dumps(proxy_clear_requests(organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_proxy_sitemap(page: int = 1):
    """List the sitemap (grouped by host) of captured requests for the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import proxy_list_sitemap
    return json.dumps(proxy_list_sitemap(page, organization_id=org_id, workspace_id=ws_id))

# NOTE: MCP `run_strix_python_*` tools (remote Python execution) removed for
# security. The underlying strix python service is no longer exposed.

@mcp.tool
async def run_strix_todo_create(title: str, description: str = "", priority: str = "normal"):
    """Create a new todo/task item for the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import todo_create
    return json.dumps(todo_create(title, description or None, priority, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_todo_list(status: str = "", priority: str = ""):
    """List todos owned by the active tenant, optionally filtered by status or priority."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import todo_list
    return json.dumps(todo_list(status or None, priority or None, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_todo_update(todo_id: str, title: str = "", description: str = "", priority: str = "", status: str = ""):
    """Update a todo owned by the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import todo_update
    return json.dumps(todo_update(todo_id, title or None, description or None, priority or None, status or None, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_todo_mark_done(todo_id: str):
    """Mark a todo owned by the active tenant as done."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import todo_mark_done
    return json.dumps(todo_mark_done(todo_id, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_todo_mark_pending(todo_id: str):
    """Mark a done todo owned by the active tenant back to pending."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import todo_mark_pending
    return json.dumps(todo_mark_pending(todo_id, organization_id=org_id, workspace_id=ws_id))

@mcp.tool
async def run_strix_todo_delete(todo_id: str):
    """Delete a todo owned by the active tenant."""
    org_id, ws_id = _resolve_mcp_tenant_scope()
    from app.services.strix_service import todo_delete
    return json.dumps(todo_delete(todo_id, organization_id=org_id, workspace_id=ws_id))


_mcp_tools_cache: list[dict] | None = None

async def list_mcp_tools() -> list[dict]:
    """Return a list of all registered MCP tools with descriptions (cached)."""
    global _mcp_tools_cache
    if _mcp_tools_cache is not None:
        return _mcp_tools_cache
    try:
        raw = await mcp.list_tools()
        tools = []
        for t in raw:
            tools.append({
                "name": t.name,
                "description": (t.description or "").strip(),
            })
        _mcp_tools_cache = sorted(tools, key=lambda x: x["name"])
        return _mcp_tools_cache
    except Exception as e:
        print(f"[!] Failed to list MCP tools: {e}")
        return []

def mount_mcp(app: FastAPI):
    """Mount the AegisCore MCP server into the existing FastAPI app."""
    mcp_app = mcp.http_app(path="/mcp")
    app.mount("/mcp", mcp_app)
