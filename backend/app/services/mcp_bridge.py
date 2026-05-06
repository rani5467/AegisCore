"""
HexStrike MCP Bridge v2.0
Integrates 100+ security tools from HexStrike AI into the CyberAI FastAPI backend.
All tools run as real Kali Linux shell commands via asyncio subprocess.
Results are broadcast over WebSocket and logged to evidence_log.md.
"""
import asyncio
import os
import shutil
from fastmcp import FastMCP
from fastapi import FastAPI
from app.api.ws import broadcast

mcp = FastMCP("HexStrike-Kali-Bridge")

EVIDENCE_LOG = os.path.join(os.path.dirname(__file__), "..", "..", "..", "evidence_log.md")


def log_evidence(tool: str, cmd: str, output: str):
    """Append tool output to the shared evidence log."""
    try:
        path = os.path.abspath(EVIDENCE_LOG)
        with open(path, "a") as f:
            f.write(f"\n### [{tool}] `{cmd}`\n```\n{output[:4000]}\n```\n")
    except Exception as e:
        print(f"[!] Evidence log write failed: {e}")


from app.services.task_manager import manager as task_manager

async def run_tool(tool: str, cmd: list[str], timeout: int = 300, background: bool = False) -> str:
    """Execute a Kali command. If background=True, returns a Task ID immediately."""
    if not shutil.which(cmd[0]):
        msg = f"[!] Tool '{cmd[0]}' not found on PATH. Install it with: apt install {cmd[0]}"
        await broadcast("terminal", {"output": msg, "tool": tool})
        return msg

    cmd_str = " ".join(cmd)
    
    # Define the execution coroutine
    async def _execute():
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            output = stdout.decode(errors="replace")
            await broadcast("terminal", {"output": output, "tool": tool, "command": cmd_str, "status": "completed"})
            log_evidence(tool, cmd_str, output)
            return output
        except Exception as e:
            err = f"[!] Error running {tool}: {e}"
            await broadcast("terminal", {"output": err, "tool": tool, "status": "failed"})
            return err

    if background:
        task_id = await task_manager.create_task(tool, cmd_str, _execute())
        msg = f"[*] Background Task Started. ID: {task_id}"
        await broadcast("terminal", {"output": msg, "tool": tool, "task_id": task_id, "status": "running"})
        return msg
    else:
        return await _execute()


# ═══════════════════════════════════════════════════════════════
# RECONNAISSANCE & NETWORK SCANNING
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_nmap(target: str, flags: str = "-sV -T4 --open"):
    """Nmap port/service scan. flags: e.g. '-sV -T4 --open -p 80,443'"""
    return await run_tool("nmap", ["nmap"] + flags.split() + [target])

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
        cmd += flags.split()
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
    return await run_tool("wpscan", ["wpscan", "--url", target] + flags.split())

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
    return await run_tool("sqlmap", ["sqlmap", "-u", target_url] + flags.split(), timeout=600)

@mcp.tool
async def run_metasploit(rhost: str, exploit_path: str, options: str = ""):
    """Run a Metasploit module via msfconsole."""
    msf_cmd = f"use {exploit_path}; set RHOSTS {rhost};"
    if options:
        for opt in options.split(";"):
            msf_cmd += f" {opt.strip()};"
    msf_cmd += " run; exit"
    return await run_tool("metasploit", ["msfconsole", "-q", "-x", msf_cmd], timeout=300)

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
    return await run_tool("netexec", ["nxc", protocol, target] + flags.split())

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
    return await run_tool("httpx", ["httpx", "-u", target] + flags.split())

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
    """Wayback Machine URL discovery."""
    return await run_tool("waybackurls", ["echo", target, "|", "waybackurls"])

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
    """Hakrawler web crawler."""
    return await run_tool("hakrawler", ["echo", target, "|", "hakrawler", "-d", str(depth)])

# ═══════════════════════════════════════════════════════════════
# XSS & INJECTION TESTING
# ═══════════════════════════════════════════════════════════════

@mcp.tool
async def run_dalfox(target: str, flags: str = ""):
    """Dalfox XSS scanner."""
    cmd = ["dalfox", "url", target]
    if flags:
        cmd += flags.split()
    return await run_tool("dalfox", cmd)

@mcp.tool
async def run_xsser(target: str, flags: str = "--auto"):
    """XSSer automated XSS framework."""
    return await run_tool("xsser", ["xsser", "-u", target] + flags.split())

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
    return await run_tool("wfuzz", ["wfuzz", "-w", wordlist] + flags.split() + [target + "/FUZZ"])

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
    return await run_tool("objdump", ["objdump"] + flags.split() + [filepath])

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

@mcp.tool
async def run_command(command: str):
    """Execute any shell command (use responsibly for lab targets)."""
    import shlex
    cmd = shlex.split(command)
    return await run_tool("shell", cmd, timeout=120)

@mcp.tool
async def get_task_status(task_id: str):
    """Retrieve the status and output of a background task."""
    task = task_manager.get_task(task_id)
    if not task:
        return f"Task {task_id} not found."
    return task

@mcp.tool
async def analyze_binary_headless(binary_path: str):
    """Perform deep binary analysis using headless Ghidra."""
    from app.services.ghidra_headless_service import GhidraHeadlessService
    from app.core import config
    
    try:
        service = GhidraHeadlessService(config.GHIDRA_INSTALL_DIR)
        result = service.analyze_binary(binary_path)
        return result
    except Exception as e:
        return f"Headless Ghidra Error: {str(e)}"

def mount_mcp(app: FastAPI):
    """Mount the HexStrike MCP server into the existing FastAPI app."""
    mcp_app = mcp.http_app(path="/mcp")
    app.mount("/mcp", mcp_app)
