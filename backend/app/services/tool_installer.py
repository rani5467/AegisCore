"""
Auto-install missing security tools on Kali Linux.
"""
import asyncio
import logging
import shutil

logger = logging.getLogger(__name__)

# Tools that can be auto-installed via apt
INSTALLABLE_TOOLS = {
    "nmap": "nmap",
    "nikto": "nikto",
    "sqlmap": "sqlmap",
    "hydra": "hydra",
    "gobuster": "gobuster",
    "whatweb": "whatweb",
    "whois": "whois",
    "dnsrecon": "dnsrecon",
    "dnsenum": "dnsenum",
    "dig": "dnsutils",
    "curl": "curl",
    "wget": "wget",
    "netcat": "netcat-openbsd",
    "nc": "netcat-openbsd",
    "tcpdump": "tcpdump",
    "masscan": "masscan",
    "ffuf": "ffuf",
    "wfuzz": "wfuzz",
    "hashcat": "hashcat",
    "john": "john",
    "crunch": "crunch",
    "medusa": "medusa",
    "aircrack-ng": "aircrack-ng",
    "openssl": "openssl",
    "ssh": "openssh-client",
    "sshpass": "sshpass",
    "ping": "iputils-ping",
    "traceroute": "inetutils-traceroute",
    "arp-scan": "arp-scan",
    "host": "dnsutils",
    "nslookup": "dnsutils",
    "theHarvester": "theharvester",
    "nuclei": "nuclei",
    "dalfox": "dalfox",
    "tshark": "tshark",
    "binwalk": "binwalk",
    "exiftool": "libimage-exiftool-perl",
    "gdb": "gdb",
    "radare2": "radare2",
    "hashcat": "hashcat",
    "socat": "socat",
    "proxychains": "proxychains4",
}


async def _sudo_available() -> bool:
    """Check if sudo is usable non-interactively (no password prompt)."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "sudo", "-n", "true",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        retcode = await asyncio.wait_for(proc.wait(), timeout=5)
        return retcode == 0
    except Exception:
        return False

async def auto_install(tool_name: str) -> bool:
    """Try to install a missing tool via apt (async). Returns True if successful."""
    if tool_name not in INSTALLABLE_TOOLS:
        return False
    if not shutil.which("sudo"):
        logger.warning("sudo not available; cannot install %s", tool_name)
        return False
    if not await _sudo_available():
        logger.warning("sudo requires password (no TTY); cannot install %s", tool_name)
        return False

    package = INSTALLABLE_TOOLS[tool_name]
    logger.info("Auto-installing %s (package: %s)...", tool_name, package)

    # P-AUDIT BYPASS-8: record privileged installation in the audit trail.
    # The package name is from the static INSTALLABLE_TOOLS whitelist (no user
    # input), but the execution was previously invisible to ExecGate's auditor.
    try:
        from app.services.audit import audit_event
        audit_event("system", "installer:apt_install",
                    {"tool": tool_name, "package": package,
                     "argv": ["sudo", "-n", "apt", "install", "-y", package],
                     "whitelist_verified": True})
    except Exception:
        pass

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "sudo", "-n", "apt", "install", "-y", package,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        retcode = await asyncio.wait_for(proc.wait(), timeout=120)
        if retcode == 0:
            logger.info("Successfully installed %s", tool_name)
            return True
        else:
            logger.error("Failed to install %s (exit code %d)", tool_name, retcode)
            return False

    except asyncio.TimeoutError:
        logger.error("Timeout installing %s", tool_name)
        if proc:
            proc.kill()
        return False
    except Exception as e:
        logger.error("Install error for %s: %s", tool_name, e)
        return False


async def check_and_install(tool_name: str) -> bool:
    """Check if tool exists, install if missing. Returns True if available."""
    if shutil.which(tool_name):
        return True
    logger.info("Tool '%s' not found. Attempting auto-install...", tool_name)
    return await auto_install(tool_name)
