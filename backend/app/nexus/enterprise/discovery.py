import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from app.nexus.memory import store_asset

try:
    from scapy.all import IP, ICMP, sr1, conf
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

def ping_host(ip_str: str) -> dict:
    """Uses Scapy with TTL heuristics, or fallback to socket scan if root/scapy fails"""
    try:
        if SCAPY_AVAILABLE:
            pkt = IP(dst=ip_str)/ICMP()
            resp = sr1(pkt, timeout=1, verbose=0)
            
            if resp is not None:
                # TTL heuristic for OS fingerprinting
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
        
    # Fallback to basic socket port 80/445/22 check if no root privileges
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
            # Single host
            network = [ipaddress.ip_address(subnet)]
        else:
            network = ipaddress.ip_network(subnet, strict=False)
            # Prevent scanning massive subnets to preserve 8GB RAM
            if network.prefixlen < 24:
                raise ValueError("Subnet too large for deterministic scan. Max /24 allowed.")
            network = list(network.hosts())
    except ValueError as e:
        print(f"[Discovery] Error: {e}")
        return []
        
    discovered = []
    
    def scan_and_store(ip_obj):
        ip_str = str(ip_obj)
        res = ping_host(ip_str)
        if res["status"] == "up":
            # STRICT SOVEREIGNTY: Assets are Unauthorized by default until approved by Admin
            store_asset(ip=res["ip"], os_info=res["os"], is_authorized=False)
            return res
        return None
        
    # Threaded deterministic scan
    with ThreadPoolExecutor(max_workers=20) as executor:
        results = executor.map(scan_and_store, network)
        
    for r in results:
        if r:
            discovered.append(r)
            
    return discovered
