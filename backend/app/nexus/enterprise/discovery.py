import asyncio
import ipaddress
import socket
import logging
from concurrent.futures import ThreadPoolExecutor
from app.nexus.memory import store_asset

logger = logging.getLogger(__name__)

try:
    from scapy.all import IP, ICMP, sr1, conf
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def _validate_ip_or_subnet(value: str) -> None:
    """Reject obviously invalid or private-injection values before passing to tools."""
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"discovery: invalid IP/subnet {value!r}: {exc}") from exc


def ping_host(ip_str: str) -> dict:
    """Uses Scapy with TTL heuristics, or fallback to nmap/socket scan if root/scapy fails.

    P-AUDIT BYPASS-4 fix: nmap fallback now uses gated_exec, not a raw subprocess call.
    """
    _validate_ip_or_subnet(ip_str)

    try:
        if SCAPY_AVAILABLE:
            try:
                pkt = IP(dst=ip_str)/ICMP()
                resp = sr1(pkt, timeout=0.8, verbose=0)
                if resp is not None:
                    ttl = resp.ttl
                    os_guess = "Unknown"
                    if ttl <= 64:
                        os_guess = "Linux/Unix"
                    elif ttl <= 128:
                        os_guess = "Windows"
                    elif ttl <= 254:
                        os_guess = "Solaris/Network Device"
                    return {"ip": ip_str, "status": "up", "os": os_guess}
            except Exception:
                pass
    except Exception:
        pass

    # Fallback 1: Quick Nmap ping scan routed through ExecGate (P-AUDIT BYPASS-4).
    # gated_exec builds an ExecRequest, validates argv, and records an audit event.
    try:
        from app.services.gated_exec import gated_exec
        res = asyncio.get_event_loop().run_until_complete(
            gated_exec(["nmap", "-sn", ip_str], source="discovery:ping_host", timeout=2)
        )
        if "Host is up" in res.get("output", ""):
            return {"ip": ip_str, "status": "up", "os": "Unknown (Nmap)"}
    except Exception:
        pass

    # Fallback 2: basic socket port 80/445/22 check
    for port in [22, 80, 445]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                if s.connect_ex((ip_str, port)) == 0:
                    os_guess = "Linux" if port == 22 else ("Windows" if port == 445 else "Unknown")
                    return {"ip": ip_str, "status": "up", "os": os_guess}
        except Exception:
            pass

    return {"ip": ip_str, "status": "down"}


def deterministic_scan(subnet: str) -> list[dict]:
    """Scans subnet deterministically and inventories assets.

    P-AUDIT BYPASS-4 fix: subnet nmap routed through gated_exec.
    """
    _validate_ip_or_subnet(subnet)
    try:
        if "/" not in subnet:
            network = [ipaddress.ip_address(subnet)]
        else:
            network = ipaddress.ip_network(subnet, strict=False)
            if network.prefixlen < 24:
                raise ValueError("Subnet too large for deterministic scan. Max /24 allowed.")
            network = list(network.hosts())
    except ValueError as e:
        logger.error("Discovery error: %s", e)
        return []

    discovered = []

    # Check if we can use nmap for the whole subnet at once (much faster).
    # P-AUDIT: routed through gated_exec instead of raw subprocess.run.
    try:
        from app.services.gated_exec import gated_exec
        logger.info("Discovery: Using gated nmap for subnet %s...", subnet)
        nmap_res = asyncio.get_event_loop().run_until_complete(
            gated_exec(["nmap", "-sn", subnet], source="discovery:deterministic_scan", timeout=30)
        )
        import re
        up_hosts = re.findall(
            r"Nmap scan report for (?:.*? )?\(?([\\d\\.]+)\\)?",
            nmap_res.get("output", ""),
        )
        for ip in up_hosts:
            res = ping_host(ip)
            if res["status"] == "up":
                store_asset(ip=res["ip"], os_info=res["os"], is_authorized=True)
                discovered.append(res)
        if discovered:
            return discovered
    except Exception as e:
        logger.warning("gated nmap subnet scan failed: %s. Falling back to threaded ping.", e)

    def scan_host(ip_obj):
        ip_str = str(ip_obj)
        res = ping_host(ip_str)
        if res["status"] == "up":
            return res
        return None

    with ThreadPoolExecutor(max_workers=20) as executor:
        results = list(executor.map(scan_host, network))

    for r in results:
        if r:
            store_asset(ip=r["ip"], os_info=r["os"], is_authorized=True)
            discovered.append(r)

    return discovered
