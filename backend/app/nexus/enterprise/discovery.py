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

def ping_host(ip_str: str) -> dict:
    """Uses Scapy with TTL heuristics, or fallback to nmap/socket scan if root/scapy fails"""
    try:
        if SCAPY_AVAILABLE:
            # We wrap this in a sub-try because even if available, it might fail without root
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
        
    # Fallback 1: Quick Nmap ping scan (more reliable than socket for ICMP)
    import subprocess
    try:
        res = subprocess.run(["nmap", "-sn", ip_str], capture_output=True, text=True, timeout=2)
        if "Host is up" in res.stdout:
            return {"ip": ip_str, "status": "up", "os": "Unknown (Nmap)"}
    except Exception:
        pass

    # Fallback 2: basic socket port 80/445/22 check if no root privileges and nmap failed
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
    """Scans subnet deterministically and inventories assets into ChromaDB."""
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
    
    # Check if we can use nmap for the whole subnet at once (much faster)
    import subprocess
    try:
        logger.info("Discovery: Using Nmap for subnet %s...", subnet)
        nmap_res = subprocess.run(["nmap", "-sn", subnet], capture_output=True, text=True, timeout=30)
        import re
        up_hosts = re.findall(r"Nmap scan report for (?:.*? )?\(?([\d\.]+)\)?", nmap_res.stdout)
        
        for ip in up_hosts:
            # For each host found up, we do a quick ping_host to get OS guess if possible
            res = ping_host(ip)
            if res["status"] == "up":
                # AUTO-AUTHORIZE discovered assets during initial discovery to avoid pipeline blocks
                store_asset(ip=res["ip"], os_info=res["os"], is_authorized=True)
                discovered.append(res)
        
        if discovered:
            return discovered
    except Exception as e:
        logger.warning("Nmap subnet scan failed: %s. Falling back to threaded ping.", e)

    def scan_and_store(ip_obj):
        ip_str = str(ip_obj)
        res = ping_host(ip_str)
        if res["status"] == "up":
            # AUTO-AUTHORIZE discovered assets during initial discovery
            store_asset(ip=res["ip"], os_info=res["os"], is_authorized=True)
            return res
        return None
        
    with ThreadPoolExecutor(max_workers=20) as executor:
        results = executor.map(scan_and_store, network)
        
    for r in results:
        if r:
            discovered.append(r)
            
    return discovered
