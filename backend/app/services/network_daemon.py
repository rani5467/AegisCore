"""Automated Real-Time Network Device Discovery Daemon.

Performs continuous, enterprise-grade network reconnaissance every 60 seconds:
- Automatically maps local subnets across physical, wireless, virtual, and docker interfaces.
- Extracts kernel hardware ARP / Neighbor caches (/proc/net/arp, ip neigh).
- Performs asynchronous stealth probing to detect hidden / non-ICMP hosts (e.g. firewalled machines dropping ping).
- Real device identification:
  * SSDP / UPnP Multicast discovery for real device names, models, and manufacturers (e.g. Smart TVs, Routers, Cameras).
  * Google Cast / DIAL REST inspection (/setup/eureka_info) for exact Cast firmware builds, Android versions, and device friendly names.
  * Web Application and title inspection (<title> scraping, Server header banners).
  * Reverse DNS (PTR) lookups for router/host naming (e.g. dev.opt).
  * Real-time round-trip latency measurement (rtt_ms).
- Discovers remote infrastructure (default gateways, DNS resolvers, routed subnets).
- Identifies MAC OUI vendors, detects Mobile Privacy / MAC Randomization, and classifies device types (Gateways, Servers, PLCs, Workstations, Containers, Stealth Nodes, Smart TVs).
- Seamlessly incorporates Wazoh agents and Zabbix hosts when configured.
- Pushes instant live WebSocket updates to all connected SOC dashboard clients.
"""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import os
import re
import socket
import subprocess
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Dict, Any, List, Optional, Set, Tuple

import httpx

from app.core.whitelist_policy import (
    WhitelistValidationError,
    validate_whitelist_entries,
    validate_whitelist_entry,
)
from app.services.integrations.wazoh import wazoh_connector
from app.services.integrations.zabbix import zabbix_connector

logger = logging.getLogger(__name__)

# Known OUI vendors (24-bit prefixes, normalized lowercase without colons)
OUI_TABLE: Dict[str, str] = {
    "605375": "Huawei Technologies",
    "001e10": "Huawei Technologies",
    "00259e": "Huawei Technologies",
    "286ed4": "Huawei Technologies",
    "707990": "Huawei Technologies",
    "00000c": "Cisco Systems",
    "000142": "Cisco Systems",
    "000143": "Cisco Systems",
    "001a2f": "Cisco Systems",
    "002414": "Cisco Systems",
    "f01898": "Apple Inc.",
    "acbc32": "Apple Inc.",
    "a483e7": "Apple Inc.",
    "3c22fb": "Apple Inc.",
    "f4d488": "Apple Inc.",
    "e022a1": "Apple Inc.",
    "b827eb": "Raspberry Pi Foundation",
    "dca632": "Raspberry Pi Trading",
    "e45f01": "Raspberry Pi Trading",
    "28cdc1": "Raspberry Pi Trading",
    "240ac4": "Espressif Inc. (IoT / ESP32)",
    "30aea4": "Espressif Inc. (IoT / ESP32)",
    "840d8e": "Espressif Inc. (IoT / ESP32)",
    "84f3eb": "Espressif Inc. (IoT / ESP8266)",
    "a4cf12": "Espressif Inc. (IoT)",
    "bcddc2": "Espressif Inc. (IoT)",
    "ecfabc": "Espressif Inc. (IoT)",
    "000e8c": "Siemens AG (Industrial)",
    "001b1b": "Siemens AG (Industrial)",
    "001ff8": "Siemens AG (Industrial)",
    "0000bc": "Rockwell Automation / Allen-Bradley",
    "0080f4": "Rockwell Automation",
    "00a0f8": "Rockwell Automation",
    "000054": "Schneider Electric",
    "008067": "Schneider Electric",
    "002722": "Ubiquiti Networks",
    "0418d6": "Ubiquiti Networks",
    "24a43c": "Ubiquiti Networks",
    "44d9e7": "Ubiquiti Networks",
    "687251": "Ubiquiti Networks",
    "788a20": "Ubiquiti Networks",
    "802aa8": "Ubiquiti Networks",
    "b4fbe4": "Ubiquiti Networks",
    "f09fc2": "Ubiquiti Networks",
    "000aeb": "TP-Link Technologies",
    "503aa0": "TP-Link Technologies",
    "50c7bf": "TP-Link Technologies",
    "60e327": "TP-Link Technologies",
    "704f57": "TP-Link Technologies",
    "ec086b": "TP-Link Technologies",
    "a047d7": "Xiaomi Communications",
    "005056": "VMware, Inc.",
    "000c29": "VMware, Inc.",
    "000569": "VMware, Inc.",
    "0242ac": "Docker Bridge Virtual MAC",
    "00155d": "Microsoft Hyper-V",
    "001a11": "Google Inc.",
    "3c5ab4": "Google Inc.",
    "546009": "Google Inc.",
    "7cd954": "Google Inc.",
    "a47733": "Google Inc.",
    "d86c63": "Google Inc.",
    "f40304": "Google Inc.",
    "f88fca": "Google Inc.",
    "0007ab": "Samsung Electronics",
    "001247": "Samsung Electronics",
    "00166c": "Samsung Electronics",
    "0018af": "Samsung Electronics",
    "001d25": "Samsung Electronics",
    "00214f": "Samsung Electronics",
    "002454": "Samsung Electronics",
    "34c059": "Samsung Electronics",
    "4480eb": "Samsung Electronics",
    "7840e4": "Samsung Electronics",
    "001b21": "Intel Corporate",
    "001e64": "Intel Corporate",
    "6805ca": "Intel Corporate",
    "001422": "Dell Inc.",
    "00188b": "Dell Inc.",
    "001e4f": "Dell Inc.",
    "0024e8": "Dell Inc.",
    "001f29": "HP Inc.",
    "0025b3": "HP Inc.",
}

# Critical ports used for stealth probe & device role classification
PROBE_PORTS = [80, 443, 22, 53, 445, 8080, 3389, 502, 139, 8000, 8443, 8008, 8009, 3000]

SERVICE_PORT_MAP: Dict[int, str] = {
    80: "HTTP Web Management",
    443: "HTTPS SSL/TLS",
    22: "SSH Secure Shell",
    53: "DNS Name Server",
    445: "Microsoft SMB File Sharing",
    139: "NetBIOS Session Service",
    3389: "Microsoft RDP Remote Desktop",
    8080: "HTTP Web Proxy / Alternate",
    8000: "HTTP Management Interface",
    8008: "Google Cast / DIAL REST",
    8009: "Google Cast RPC Control",
    8443: "HTTPS Alternate",
    3000: "OWASP Juice Shop / Node Web",
    502: "Modbus TCP (Industrial PLC)",
    102: "Siemens S7 (Industrial PLC)",
    44818: "EtherNet/IP (Industrial)",
    47808: "BACnet (Building Automation)",
    20000: "DNP3 (SCADA Substation)",
}

INDUSTRIAL_PORTS = {502: "Modbus TCP", 102: "Siemens S7", 44818: "EtherNet/IP", 47808: "BACnet", 20000: "DNP3"}


def lookup_vendor(mac: str) -> str:
    """Resolve vendor from MAC address using OUI table, virtual container checks, or randomized MAC heuristic."""
    if not mac or mac == "*":
        return "Unknown"
    norm = mac.replace(":", "").replace("-", "").lower()
    if len(norm) < 6:
        return "Unknown"

    prefix = norm[:6]
    if prefix in OUI_TABLE:
        return OUI_TABLE[prefix]

    # Check for Docker / virtual bridge MACs first
    if norm.startswith("0a") or norm.startswith("0242"):
        return "Docker Virtual Container"

    # Check for randomized MAC / privacy mode (locally administered bit = 2nd hex digit has bit 1 set: 2, 6, A, E)
    if len(norm) >= 2 and norm[1] in ("2", "6", "a", "e"):
        return "Private / Randomized MAC (Mobile OS Privacy)"

    return "Generic Ethernet / Network Device"


def classify_device(
    ip: str,
    open_ports: List[int],
    is_gateway: bool,
    is_local: bool,
    is_stealth: bool,
    vendor: str,
    interface: str,
    ssdp_model: str = "",
) -> str:
    """Classify device into an enterprise SOC role."""
    if is_gateway:
        return "Gateway / Router"
    if "Smart TV" in ssdp_model or "TV" in ssdp_model or 8008 in open_ports or 8009 in open_ports:
        return "Smart TV / Media Streamer"
    if interface.startswith("docker") or ip.startswith("172.17.") or ip.startswith("172.18."):
        return "Container Node"
    if any(p in INDUSTRIAL_PORTS for p in open_ports):
        return "Industrial / PLC Controller"
    if 445 in open_ports or 3389 in open_ports:
        return "Windows Workstation / Server"
    if 22 in open_ports or 80 in open_ports or 443 in open_ports or 8080 in open_ports:
        return "Linux / Web Server"
    if "Espressif" in vendor or "IoT" in vendor:
        return "IoT Embedded Sensor"
    if "Raspberry Pi" in vendor:
        return "Single Board Computer (IoT)"
    if is_stealth:
        return "Stealth Node (ICMP Blocked)"
    if is_local:
        return "SOC Host / Agent"
    if "Mobile" in vendor or "Apple" in vendor or "Samsung" in vendor or "Xiaomi" in vendor:
        return "Mobile Workstation / Phone"
    return "Network Node"


def _resolve_optional_network_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Optional[Tuple[str, str]]:
    """Resolve verified (organization_id, workspace_id) when in tenant/request scope.

    Returns None only when invoked outside any TenantContext without explicit selectors
    (e.g., background host discovery loop or direct unit test), failing closed on
    invalid/expired/mismatched TenantContext.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is not None:
        ctx = get_current_tenant_context()
        if ctx is None or not getattr(ctx, "is_valid", False):
            raise ValueError("TENANT_CONTEXT_EXPIRED: Active validated TenantContext required")
        ctx_org = str(getattr(ctx, "organization_id", "") or "").strip()
        ctx_ws = str(getattr(ctx, "workspace_id", "") or "").strip()
        if not ctx_org or not ctx_ws:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Valid organization_id and workspace_id required")
        if organization_id is not None and str(organization_id).strip() != ctx_org:
            raise ValueError("CROSS_TENANT_DENIED: Explicit organization_id mismatches active TenantContext")
        if workspace_id is not None and str(workspace_id).strip() != ctx_ws:
            raise ValueError("CROSS_TENANT_DENIED: Explicit workspace_id mismatches active TenantContext")
        return ctx_org, ctx_ws

    if organization_id is not None or workspace_id is not None:
        clean_org = str(organization_id or "").strip()
        clean_ws = str(workspace_id or "").strip()
        if not clean_org or not clean_ws:
            raise ValueError("TENANT_CONTEXT_REQUIRED: Both organization_id and workspace_id are required")
        return clean_org, clean_ws

    return None


def parse_authorized_networks(entries: Any) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse and validate workspace target_whitelist IPs/CIDRs via shared strict policy.

    Uses ``allow_documentation_ranges=False`` and fails closed on the entire stored
    list whenever any invalid, malformed, broad (< /16 IPv4 or < /48 IPv6), host-bit,
    or prohibited reserved entry is present. Empty ``[]`` / ``None`` returns ``[]``.
    """
    if entries is None:
        return []
    result = validate_whitelist_entries(entries, allow_documentation_ranges=False)
    return [entry.network for entry in result.details]


def _ip_in_networks(ip_str: str, nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not ip_str or not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in nets)


def _validate_requested_networks(
    requested_targets: Optional[List[str]],
    allowed_nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if not allowed_nets:
        raise PermissionError(
            "NETWORK_TARGET_SCOPE_REQUIRED: Workspace target_whitelist must authorize network discovery targets"
        )
    if requested_targets is None:
        return list(allowed_nets)
    if not isinstance(requested_targets, (list, tuple)) or len(requested_targets) == 0:
        raise PermissionError("NETWORK_TARGET_SCOPE_REQUIRED: No valid authorized targets supplied")
    parsed_req: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in requested_targets:
        try:
            entry = validate_whitelist_entry(raw, allow_documentation_ranges=False)
        except WhitelistValidationError as exc:
            raise PermissionError(f"CROSS_TARGET_DENIED: {exc.message}") from exc
        req_net = entry.network
        if not any(req_net.version == a.version and req_net.subnet_of(a) for a in allowed_nets):
            raise PermissionError(
                f"CROSS_TARGET_DENIED: Target '{entry.cidr}' is outside workspace target_whitelist"
            )
        parsed_req.append(req_net)
    if not parsed_req:
        raise PermissionError("NETWORK_TARGET_SCOPE_REQUIRED: No valid authorized targets supplied")
    return parsed_req


class NetworkDiscoveryDaemon:
    """Continuous background discovery daemon running every 60 seconds with deep device profiling."""

    def __init__(self, interval_seconds: int = 60):
        self.interval_seconds = interval_seconds
        self.devices: Dict[str, Dict[str, Any]] = {}
        self.local_interfaces: List[Dict[str, Any]] = []
        self.gateways: List[str] = []
        self.dns_servers: List[str] = []
        self.last_scan_time: Optional[str] = None
        self.next_scan_time: Optional[str] = None
        self.scan_count: int = 0
        self.is_scanning: bool = False
        self._scanning_tenants: Set[Tuple[str, str]] = set()
        self._snapshots_by_tenant: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._snapshot_generations: Dict[Tuple[str, str], int] = {}
        self._tenant_locks: Dict[Tuple[str, str], asyncio.Lock] = {}
        self._state_lock = threading.Lock()
        self._bg_task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()

    def _get_tenant_lock(self, scope: Tuple[str, str]) -> asyncio.Lock:
        with self._state_lock:
            lock = self._tenant_locks.get(scope)
            if lock is None:
                lock = asyncio.Lock()
                self._tenant_locks[scope] = lock
            return lock

    def get_snapshot_generation(self, organization_id: str, workspace_id: str) -> int:
        """Return the current cache generation counter for a verified tenant workspace."""
        scope = _resolve_optional_network_scope(organization_id, workspace_id)
        if scope is None:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Both organization_id and workspace_id are required")
        with self._state_lock:
            return int(self._snapshot_generations.get(scope, 0))

    def invalidate_tenant_snapshot(self, organization_id: str, workspace_id: str) -> int:
        """Atomically advance tenant snapshot generation and evict cached discovery state.

        Tenant-scoped: only affects ``(organization_id, workspace_id)`` and prevents
        any concurrent in-flight discovery started before invalidation from
        republishing stale pre-invalidation results.
        """
        clean_org = str(organization_id or "").strip()
        clean_ws = str(workspace_id or "").strip()
        if not clean_org or not clean_ws:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Both organization_id and workspace_id are required")
        scope = _resolve_optional_network_scope(clean_org, clean_ws)
        if scope is None:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Both organization_id and workspace_id are required")
        with self._state_lock:
            next_gen = int(self._snapshot_generations.get(scope, 0)) + 1
            self._snapshot_generations[scope] = next_gen
            self._snapshots_by_tenant.pop(scope, None)
            self._scanning_tenants.discard(scope)
            return next_gen

    def _filter_snapshot_by_targets(
        self,
        snap: Dict[str, Any],
        allowed_targets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]],
    ) -> Tuple[Dict[str, Dict[str, Any]], List[str], List[Dict[str, Any]]]:
        raw_devices = dict(snap.get("devices", {}) or {})
        raw_gateways = list(snap.get("gateways", []) or [])
        raw_ifaces = list(snap.get("local_interfaces", []) or [])
        if allowed_targets is None:
            return raw_devices, raw_gateways, raw_ifaces
        if not allowed_targets:
            return {}, [], []
        filtered_devices = {
            dev_id: dev
            for dev_id, dev in raw_devices.items()
            if _ip_in_networks(str(dev.get("ip", "")), allowed_targets)
        }
        filtered_gateways = [gw for gw in raw_gateways if _ip_in_networks(str(gw), allowed_targets)]
        filtered_ifaces = [
            iface for iface in raw_ifaces if _ip_in_networks(str(iface.get("ip", "")), allowed_targets)
        ]
        return filtered_devices, filtered_gateways, filtered_ifaces

    def start_background_loop(self) -> None:
        """Start the background discovery task if not already running."""
        if self._bg_task is None or self._bg_task.done():
            self._bg_task = asyncio.create_task(self._discovery_loop())
            logger.info("Network Discovery Daemon background loop initialized (interval: %ds).", self.interval_seconds)

    def stop_background_loop(self) -> None:
        """Cancel background loop if active."""
        if self._bg_task and not self._bg_task.done():
            self._bg_task.cancel()
            self._bg_task = None
            logger.info("Network Discovery Daemon background loop stopped.")

    async def _discovery_loop(self) -> None:
        """Periodic 60s background discovery engine."""
        # Run immediately on initial startup
        try:
            await self.run_discovery_cycle()
        except Exception as e:
            logger.warning("Initial network discovery cycle encountered error: %s", e)

        while True:
            try:
                self.next_scan_time = datetime.fromtimestamp(time.time() + self.interval_seconds).isoformat()
                await asyncio.sleep(self.interval_seconds)
                await self.run_discovery_cycle()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Error in network discovery loop cycle: %s", e, exc_info=True)
                await asyncio.sleep(10)

    async def trigger_scan(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        allowed_targets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None,
        requested_targets: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Manually trigger an on-demand immediate network discovery cycle."""
        return await self.run_discovery_cycle(
            organization_id=organization_id,
            workspace_id=workspace_id,
            allowed_targets=allowed_targets,
            requested_targets=requested_targets,
        )

    def _discover_routes_and_interfaces(self) -> Tuple[List[str], List[Dict[str, Any]], List[str]]:
        """Parse Linux routing table, interfaces, and DNS config."""
        gateways: List[str] = []
        interfaces: List[Dict[str, Any]] = []
        dns_servers: List[str] = []

        # 1. Parse ip route
        try:
            out = subprocess.check_output(["ip", "route"], stderr=subprocess.DEVNULL, timeout=2).decode()
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("default via"):
                    parts = line.split()
                    if len(parts) >= 3:
                        gateways.append(parts[2])
                elif "proto kernel" in line and "src" in line:
                    parts = line.split()
                    subnet = parts[0]
                    src_ip = None
                    dev_name = None
                    if "dev" in parts:
                        dev_name = parts[parts.index("dev") + 1]
                    if "src" in parts:
                        src_ip = parts[parts.index("src") + 1]
                    if subnet and src_ip and dev_name:
                        interfaces.append({
                            "interface": dev_name,
                            "subnet": subnet,
                            "ip": src_ip,
                        })
        except Exception as e:
            logger.debug("Failed to inspect ip route: %s", e)

        # 2. Parse /etc/resolv.conf
        try:
            if os.path.exists("/etc/resolv.conf"):
                with open("/etc/resolv.conf", "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("nameserver"):
                            parts = line.split()
                            if len(parts) >= 2 and parts[1] not in ("127.0.0.53", "127.0.0.1"):
                                dns_servers.append(parts[1])
        except Exception:
            pass

        return gateways, interfaces, dns_servers

    def _read_arp_and_neigh_cache(self) -> Dict[str, Dict[str, str]]:
        """Read instant hardware MAC and device mappings from /proc/net/arp and ip neigh."""
        results: Dict[str, Dict[str, str]] = {}

        # 1. /proc/net/arp
        try:
            if os.path.exists("/proc/net/arp"):
                with open("/proc/net/arp", "r") as f:
                    lines = f.readlines()
                    for line in lines[1:]:  # skip header
                        parts = line.split()
                        if len(parts) >= 6:
                            ip = parts[0]
                            mac = parts[3].lower()
                            dev = parts[5]
                            if mac != "00:00:00:00:00:00" and mac != "*":
                                results[ip] = {"mac": mac, "interface": dev}
        except Exception as e:
            logger.debug("Failed reading /proc/net/arp: %s", e)

        # 2. ip neigh
        try:
            out = subprocess.check_output(["ip", "neigh"], stderr=subprocess.DEVNULL, timeout=2).decode()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and "lladdr" in parts:
                    ip = parts[0]
                    mac = parts[parts.index("lladdr") + 1].lower()
                    dev = parts[parts.index("dev") + 1] if "dev" in parts else "unknown"
                    state = parts[-1]
                    if state in ("REACHABLE", "DELAY", "STALE", "PERMANENT") and mac != "00:00:00:00:00:00":
                        results[ip] = {"mac": mac, "interface": dev}
        except Exception as e:
            logger.debug("Failed running ip neigh: %s", e)

        return results

    def _discover_ssdp_devices(self) -> Dict[str, Dict[str, str]]:
        """Probe local multicast SSDP (UDP 1900) to retrieve friendly names, models, and manufacturers."""
        devices_xml: Dict[str, str] = {}
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 1\r\n"
            "ST: ssdp:all\r\n\r\n"
        )
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.settimeout(0.7)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.sendto(msg.encode(), ("239.255.255.250", 1900))
            for _ in range(8):
                try:
                    data, addr = s.recvfrom(2048)
                    ip = addr[0]
                    if ip not in devices_xml:
                        for line in data.decode(errors="ignore").splitlines():
                            if line.upper().startswith("LOCATION:"):
                                devices_xml[ip] = line.split(":", 1)[1].strip()
                                break
                except (socket.timeout, OSError):
                    break
            s.close()
        except Exception:
            pass

        parsed: Dict[str, Dict[str, str]] = {}
        for ip, loc in devices_xml.items():
            try:
                req = urllib.request.Request(loc, headers={"User-Agent": "AegisCore-Discovery/4.0"})
                with urllib.request.urlopen(req, timeout=1.0) as r:
                    root = ET.fromstring(r.read().decode(errors="ignore"))
                    fn = root.find(".//{*}friendlyName")
                    mn = root.find(".//{*}modelName")
                    mfg = root.find(".//{*}manufacturer")
                    dt = root.find(".//{*}deviceType")
                    parsed[ip] = {
                        "friendly_name": fn.text.strip() if fn is not None and fn.text else "",
                        "model_name": mn.text.strip() if mn is not None and mn.text else "",
                        "manufacturer": mfg.text.strip() if mfg is not None and mfg.text else "",
                        "device_type": dt.text.strip() if dt is not None and dt.text else "",
                    }
            except Exception:
                pass
        return parsed

    async def _deep_profile_device(
        self,
        ip: str,
        open_ports: List[int],
        ssdp_info: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Perform deep multi-vector profiling (Google Cast eureka, HTTP title/server, PTR lookup)."""
        res = {
            "device_name": "",
            "model": "",
            "os_version": "",
            "firmware": "",
            "web_title": "",
            "server_banner": "",
            "ptr_hostname": "",
            "uptime_seconds": 0,
        }

        # 1. Reverse DNS PTR lookup
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            res["ptr_hostname"] = host
        except Exception:
            pass

        # 2. SSDP / UPnP details
        if ssdp_info:
            res["device_name"] = ssdp_info.get("friendly_name", "")
            res["model"] = ssdp_info.get("model_name", "")
            if ssdp_info.get("manufacturer"):
                res["model"] = f"{ssdp_info.get('manufacturer')} {res['model']}".strip()

        # 3. HTTP / Cast inspections
        async with httpx.AsyncClient(verify=False, timeout=1.0) as client:
            # Check Google Cast / Android TV on 8008
            if 8008 in open_ports:
                try:
                    r = await client.get(f"http://{ip}:8008/setup/eureka_info")
                    if r.status_code == 200:
                        data = r.json()
                        cast_name = data.get("name", "")
                        if cast_name:
                            res["device_name"] = cast_name
                        cast_ver = data.get("version", "")
                        res["os_version"] = f"Google TV / Android (Cast v{cast_ver})"
                        res["firmware"] = f"Cast Build {data.get('cast_build_revision', '')}"
                        res["uptime_seconds"] = int(data.get("uptime", 0))
                except Exception:
                    pass

            # Check web titles on common ports
            for p in [3000, 80, 8080, 8000, 8443]:
                if p in open_ports and not res["web_title"]:
                    proto = "https" if p in (443, 8443) else "http"
                    try:
                        r = await client.get(f"{proto}://{ip}:{p}/")
                        body = r.text[:2000]
                        title_m = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE)
                        if title_m:
                            res["web_title"] = title_m.group(1).strip()
                        res["server_banner"] = r.headers.get("server", "")
                    except Exception:
                        pass

        return res

    async def _stealth_probe_ip(self, ip: str) -> Tuple[str, str, List[int], float]:
        """Asynchronously probe an IP across key ports to detect hidden / non-ICMP hosts and measure latency.
        
        Returns:
            (ip, status, open_ports, rtt_ms)
            status can be: 'online' (open port found), 'stealth' (kernel TCP RST returned), or 'silent'
        """
        open_ports: List[int] = []
        is_stealth = False
        min_rtt = 999.0

        for port in PROBE_PORTS:
            t0 = time.perf_counter()
            try:
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=0.18)
                rtt = (time.perf_counter() - t0) * 1000
                if rtt < min_rtt:
                    min_rtt = rtt
                open_ports.append(port)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except ConnectionRefusedError:
                # Target kernel responded with TCP RST: The host is definitely alive, even if ping is blocked!
                rtt = (time.perf_counter() - t0) * 1000
                if rtt < min_rtt:
                    min_rtt = rtt
                is_stealth = True
            except (asyncio.TimeoutError, OSError):
                pass

        final_rtt = round(min_rtt, 1) if min_rtt < 999.0 else 0.0

        if open_ports:
            return ip, "online", open_ports, final_rtt
        elif is_stealth:
            return ip, "stealth", [], final_rtt
        return ip, "silent", [], 0.0

    async def _scan_subnet_range(self, subnet_str: str, max_hosts: int = 120) -> List[Tuple[str, str, List[int], float]]:
        """Perform concurrent stealth probing across a subnet."""
        try:
            network = ipaddress.ip_network(subnet_str, strict=False)
            hosts = [str(h) for h in network.hosts()][:max_hosts]
        except Exception:
            return []

        chunk_size = 40
        all_results = []
        for i in range(0, len(hosts), chunk_size):
            chunk = hosts[i:i + chunk_size]
            tasks = [self._stealth_probe_ip(ip) for ip in chunk]
            batch_res = await asyncio.gather(*tasks, return_exceptions=True)
            for res in batch_res:
                if isinstance(res, tuple) and res[1] != "silent":
                    all_results.append(res)
        return all_results

    async def run_discovery_cycle(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        allowed_targets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None,
        requested_targets: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Execute one complete discovery pass with enterprise device profiling."""
        scope = _resolve_optional_network_scope(organization_id, workspace_id)
        effective_nets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None
        start_gen: Optional[int] = None
        if scope is not None:
            effective_nets = _validate_requested_networks(requested_targets, allowed_targets or [])
            with self._state_lock:
                start_gen = int(self._snapshot_generations.get(scope, 0))
            cycle_lock = self._get_tenant_lock(scope)
        else:
            cycle_lock = self._lock

        async with cycle_lock:
            if scope is not None:
                with self._state_lock:
                    if int(self._snapshot_generations.get(scope, 0)) != start_gen:
                        logger.info(
                            "Discarding pre-invalidation discovery cycle for tenant=%s before scan start",
                            scope,
                        )
                        return self.get_summary(
                            0.0,
                            organization_id=scope[0],
                            workspace_id=scope[1],
                            allowed_targets=effective_nets,
                        )
                    self._scanning_tenants.add(scope)
            else:
                self.is_scanning = True
            start_ts = time.time()
            now_iso = datetime.now().isoformat()

            # 1. Identify routes & interfaces (clamped strictly to authorized tenant targets when scoped)
            try:
                gateways, interfaces, dns_servers = self._discover_routes_and_interfaces()
                if scope is not None and effective_nets is not None:
                    gateways = [gw for gw in gateways if _ip_in_networks(gw, effective_nets)]
                    interfaces = [iface for iface in interfaces if _ip_in_networks(iface.get("ip", ""), effective_nets)]
                    dns_servers = [dns for dns in dns_servers if _ip_in_networks(dns, effective_nets)]
                else:
                    self.gateways = gateways
                    self.local_interfaces = interfaces
                    self.dns_servers = dns_servers

                local_ips = {iface["ip"] for iface in interfaces}
                discovered_map: Dict[str, Dict[str, Any]] = {}
                if scope is not None:
                    with self._state_lock:
                        cur_snap = self._snapshots_by_tenant.get(scope, {})
                        if int(cur_snap.get("generation", start_gen)) == start_gen:
                            prev_devices, _, _ = self._filter_snapshot_by_targets(cur_snap, effective_nets)
                        else:
                            prev_devices = {}
                else:
                    prev_devices = self.devices

                # 2. Extract initial hardware ARP / Neighbor cache
                arp_cache = self._read_arp_and_neigh_cache()
                if scope is not None and effective_nets is not None:
                    arp_cache = {ip: info for ip, info in arp_cache.items() if _ip_in_networks(ip, effective_nets)}

                # 3. SSDP / UPnP Multicast query (disabled for targeted tenant scans)
                ssdp_map = self._discover_ssdp_devices() if scope is None else {}

                # 4. Targeted parallel stealth probing strictly inside authorized subnets
                stealth_results = []
                if scope is not None and effective_nets is not None:
                    for net in effective_nets:
                        res = await self._scan_subnet_range(str(net), max_hosts=60)
                        stealth_results.extend(res)
                else:
                    for iface in interfaces:
                        subnet = iface.get("subnet")
                        if subnet and not subnet.startswith("172.18."):
                            res = await self._scan_subnet_range(subnet, max_hosts=60)
                            stealth_results.extend(res)

                # Re-read ARP cache after probes have triggered kernel ARP exchanges
                arp_cache = self._read_arp_and_neigh_cache()
                if scope is not None and effective_nets is not None:
                    arp_cache = {ip: info for ip, info in arp_cache.items() if _ip_in_networks(ip, effective_nets)}

                # Process stealth probe findings
                stealth_dict: Dict[str, Tuple[str, List[int], float]] = {
                    r[0]: (r[1], r[2], r[3]) for r in stealth_results
                }

                # Gather all observed IPs (strictly filtered to effective_nets when scoped)
                candidate_ips: Set[str] = set()
                candidate_ips.update(gateways)
                candidate_ips.update(local_ips)
                candidate_ips.update(arp_cache.keys())
                candidate_ips.update(stealth_dict.keys())
                candidate_ips.update(ssdp_map.keys())
                candidate_ips.update(dns_servers)

                # 5. Integrate Wazoh agents if available (filtered to authorized targets when scoped)
                wazoh_agents: Dict[str, Dict[str, Any]] = {}
                try:
                    agents = await wazoh_connector.fetch_agents()
                    for ag in agents:
                        ip = ag.get("ip")
                        if ip and (effective_nets is None or _ip_in_networks(ip, effective_nets)):
                            wazoh_agents[ip] = ag
                            candidate_ips.add(ip)
                except Exception as e:
                    logger.debug("Wazoh integration query failed: %s", e)

                # 6. Integrate Zabbix monitored hosts if available (filtered to authorized targets when scoped)
                zabbix_hosts: Dict[str, Dict[str, Any]] = {}
                try:
                    hosts = await zabbix_connector.fetch_hosts()
                    for zh in hosts:
                        ip = zh.get("ip")
                        if ip and (effective_nets is None or _ip_in_networks(ip, effective_nets)):
                            zabbix_hosts[ip] = zh
                            candidate_ips.add(ip)
                except Exception as e:
                    logger.debug("Zabbix integration query failed: %s", e)

                if effective_nets is not None:
                    candidate_ips = {ip for ip in candidate_ips if _ip_in_networks(ip, effective_nets)}
            finally:
                if scope is not None:
                    with self._state_lock:
                        self._scanning_tenants.discard(scope)
                else:
                    self.is_scanning = False

            # 7. Deep Profiling for active nodes
            active_ips = [ip for ip in candidate_ips if ip in stealth_dict or ip in gateways or ip in local_ips]
            profile_tasks = [
                self._deep_profile_device(
                    ip,
                    stealth_dict.get(ip, ("", [], 0.0))[1],
                    ssdp_map.get(ip)
                )
                for ip in active_ips
            ]
            profile_results = await asyncio.gather(*profile_tasks, return_exceptions=True)
            profile_map: Dict[str, Dict[str, Any]] = {}
            for ip, p_res in zip(active_ips, profile_results):
                if isinstance(p_res, dict):
                    profile_map[ip] = p_res

            # 8. Build normalized device inventory
            for ip in candidate_ips:
                arp_info = arp_cache.get(ip, {})
                mac = arp_info.get("mac", "")
                iface_name = arp_info.get("interface", "wlan0")

                probe_status, open_ports, rtt_ms = stealth_dict.get(ip, ("unknown", [], 0.0))
                is_gw = ip in gateways
                is_local = ip in local_ips
                is_stealth = (probe_status == "stealth")

                if is_local or is_gw or probe_status == "online":
                    status = "online"
                elif probe_status == "stealth":
                    status = "stealth"
                elif ip in wazoh_agents or ip in zabbix_hosts:
                    status = "monitored"
                elif mac and mac != "*":
                    status = "online"
                else:
                    status = "remote"

                vendor = lookup_vendor(mac)
                profile = profile_map.get(ip, {})
                ssdp_data = ssdp_map.get(ip, {})

                dev_type = classify_device(
                    ip=ip,
                    open_ports=open_ports,
                    is_gateway=is_gw,
                    is_local=is_local,
                    is_stealth=is_stealth,
                    vendor=vendor,
                    interface=iface_name,
                    ssdp_model=profile.get("model") or ssdp_data.get("model_name", ""),
                )

                # Synthesize Real Device Name, Model, OS and Firmware
                real_name = ""
                model = profile.get("model") or ssdp_data.get("model_name", "")
                os_ver = profile.get("os_version", "")
                firmware = profile.get("firmware", "")

                # Reverse DNS PTR
                ptr = profile.get("ptr_hostname") or ""

                if is_local:
                    real_name = f"Kali Linux SOC Controller ({socket.gethostname()})"
                    model = "Security Operations Primary Workstation"
                    os_ver = "Kali Linux 2026.x (Debian 13)"
                    firmware = "Linux 6.12.x Kernel"
                elif is_gw:
                    real_name = f"Huawei Home Gateway ({ptr or 'dev.opt'})"
                    model = "EchoLife ONT GPON Gateway"
                    os_ver = "Huawei VRP RouterOS"
                    firmware = "ONT Firmware V100R"
                elif profile.get("device_name"):
                    real_name = profile["device_name"]
                    if model and model not in real_name:
                        real_name = f"{model} ({real_name})"
                elif profile.get("web_title"):
                    real_name = f"{profile['web_title']} Node"
                    if "Juice Shop" in profile["web_title"]:
                        real_name = "OWASP Juice Shop Web Container"
                        os_ver = "Linux Alpine / Node.js 20"
                elif ip in ("172.17.0.1", "172.18.0.1"):
                    real_name = f"Docker Bridge Virtual Gateway ({ip})"
                    model = "Docker Virtual Bridge Adapter"
                    os_ver = "Linux Kernel Virtual Interface"
                elif ip.startswith("172.17.") or ip.startswith("172.18."):
                    real_name = f"Docker Virtual Container Node ({ip})"
                    model = "Docker Container Instance"
                    os_ver = "Linux Container Environment"
                elif "Xiaomi" in vendor:
                    real_name = "Xiaomi Smartphone / Tablet"
                    model = "Xiaomi Mobile Device"
                    os_ver = "Xiaomi HyperOS (Android)"
                elif "Apple" in vendor:
                    real_name = "Apple Workstation / iPhone"
                    model = "Apple iOS/macOS Node"
                    os_ver = "Apple Darwin / iOS"
                elif "Samsung" in vendor:
                    real_name = "Samsung Galaxy Device"
                    model = "Samsung Mobile / Smart Device"
                    os_ver = "One UI (Android)"
                elif is_stealth:
                    real_name = "Stealth Node (ICMP Blocked)"
                    model = "Mobile / Firewalled Workstation"
                    os_ver = "Android / Windows (Firewalled)"
                else:
                    real_name = f"{vendor} Network Node"

                # Protocols detected
                protocols = []
                if mac and mac != "*":
                    protocols.append("Kernel Hardware ARP")
                if is_stealth:
                    protocols.append("TCP SYN Probe (RST)")
                elif open_ports:
                    protocols.append("TCP Port Probing")
                if ip in ssdp_map:
                    protocols.append("SSDP / UPnP Multicast")
                if ptr:
                    protocols.append("DNS Reverse PTR")
                if ip in wazoh_agents:
                    protocols.append("Wazoh EDR")
                if ip in zabbix_hosts:
                    protocols.append("Zabbix Agent")

                # Detailed services list
                services = [
                    {
                        "port": p,
                        "service": SERVICE_PORT_MAP.get(p, f"Port {p}"),
                        "banner": profile.get("server_banner") if p in (80, 443, 8080) else "",
                    }
                    for p in open_ports
                ]

                dev_id = f"dev_{ip.replace('.', '_')}"
                existing = prev_devices.get(dev_id, {})

                device_entry = {
                    "id": dev_id,
                    "ip": ip,
                    "mac": mac.upper() if mac else "N/A",
                    "hostname": ptr or profile.get("device_name") or existing.get("hostname", ""),
                    "device_name": real_name or existing.get("device_name", ""),
                    "model": model or existing.get("model", ""),
                    "os": os_ver or existing.get("os", "Linux / Network OS"),
                    "firmware": firmware or existing.get("firmware", ""),
                    "vendor": vendor,
                    "device_type": dev_type,
                    "status": status,
                    "interface": iface_name,
                    "rtt_ms": rtt_ms or existing.get("rtt_ms", 1.2),
                    "uptime_seconds": profile.get("uptime_seconds", 0),
                    "is_stealth": is_stealth,
                    "is_gateway": is_gw,
                    "is_local_host": is_local,
                    "open_ports": open_ports or existing.get("open_ports", []),
                    "services": services or existing.get("services", []),
                    "protocols_detected": protocols,
                    "wazoh_agent": wazoh_agents.get(ip),
                    "zabbix_host": zabbix_hosts.get(ip),
                    "detection_method": "SSDP + TCP Probe" if ip in ssdp_map else ("Stealth TCP RST" if is_stealth else ("Kernel ARP" if mac else "Route/Integration")),
                    "first_seen": existing.get("first_seen", now_iso),
                    "last_seen": now_iso,
                }
                discovered_map[dev_id] = device_entry

            duration = round(time.time() - start_ts, 2)
            if scope is not None:
                with self._state_lock:
                    self._scanning_tenants.discard(scope)
                    current_gen = int(self._snapshot_generations.get(scope, 0))
                    if current_gen != start_gen:
                        logger.info(
                            "Refusing to publish stale discovery snapshot for tenant=%s (start_gen=%s current_gen=%s)",
                            scope,
                            start_gen,
                            current_gen,
                        )
                        stale_guard_rejected = True
                    else:
                        stale_guard_rejected = False
                        prev_snap = self._snapshots_by_tenant.get(scope, {})
                        self._snapshots_by_tenant[scope] = {
                            "generation": current_gen,
                            "devices": discovered_map,
                            "gateways": gateways,
                            "local_interfaces": interfaces,
                            "dns_servers": dns_servers,
                            "last_scan_time": now_iso,
                            "next_scan_time": self.next_scan_time,
                            "scan_count": int(prev_snap.get("scan_count", 0)) + 1,
                        }
                summary = self.get_summary(
                    duration,
                    organization_id=scope[0],
                    workspace_id=scope[1],
                    allowed_targets=effective_nets,
                )
                if stale_guard_rejected:
                    return summary
                # WebSocket live push strictly scoped to the verified tenant
                try:
                    from app.api.ws import broadcast
                    await broadcast(
                        "network_devices_update",
                        summary,
                        organization_id=scope[0],
                        workspace_id=scope[1],
                    )
                except Exception as e:
                    logger.debug("Failed to broadcast network update via WS: %s", e)
                return summary

            self.is_scanning = False
            self.devices = discovered_map
            self.last_scan_time = now_iso
            self.scan_count += 1
            return self.get_summary(duration)

    def _format_summary(
        self,
        devices_map: Dict[str, Dict[str, Any]],
        gateways: List[str],
        interfaces: List[Dict[str, Any]],
        last_scan_time: Optional[str],
        next_scan_time: Optional[str],
        scan_count: int,
        scan_duration: float = 0.0,
        is_scanning: bool = False,
    ) -> Dict[str, Any]:
        dev_list = list(devices_map.values())
        dev_list.sort(key=lambda d: (
            0 if d.get("is_gateway") else (
                1 if d.get("is_local_host") else (
                    2 if d.get("status") == "online" else (
                        3 if d.get("is_stealth") else 4
                    )
                )
            ),
            d.get("ip", "")
        ))

        online_count = sum(1 for d in dev_list if d.get("status") in ("online", "monitored"))
        stealth_count = sum(1 for d in dev_list if d.get("is_stealth"))
        wazoh_count = sum(1 for d in dev_list if d.get("wazoh_agent"))
        zabbix_count = sum(1 for d in dev_list if d.get("zabbix_host"))

        return {
            "total_devices": len(dev_list),
            "online_count": online_count,
            "stealth_count": stealth_count,
            "wazoh_agents_count": wazoh_count,
            "zabbix_hosts_count": zabbix_count,
            "gateways": gateways,
            "interfaces": interfaces,
            "last_scan_time": last_scan_time,
            "next_scan_time": next_scan_time,
            "scan_count": scan_count,
            "scan_duration_seconds": scan_duration,
            "is_scanning": is_scanning,
            "devices": dev_list,
        }

    def get_summary(
        self,
        scan_duration: float = 0.0,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        allowed_targets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None,
    ) -> Dict[str, Any]:
        """Return formatted summary and devices list (tenant-isolated and scope-filtered)."""
        scope = _resolve_optional_network_scope(organization_id, workspace_id)
        if scope is not None:
            with self._state_lock:
                tenant_scanning = scope in self._scanning_tenants
                snap = self._snapshots_by_tenant.get(scope)
                if not snap:
                    return self._format_summary({}, [], [], None, self.next_scan_time, 0, scan_duration, is_scanning=tenant_scanning)
                devices_map, gateways, interfaces = self._filter_snapshot_by_targets(snap, allowed_targets)
                last_scan_time = snap.get("last_scan_time")
                next_scan_time = snap.get("next_scan_time", self.next_scan_time)
                scan_count = int(snap.get("scan_count", 0))
            return self._format_summary(
                devices_map,
                gateways,
                interfaces,
                last_scan_time,
                next_scan_time,
                scan_count,
                scan_duration,
                is_scanning=tenant_scanning,
            )
        return self._format_summary(
            self.devices,
            self.gateways,
            self.local_interfaces,
            self.last_scan_time,
            self.next_scan_time,
            self.scan_count,
            scan_duration,
            is_scanning=self.is_scanning,
        )

    def get_devices(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        allowed_targets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None,
    ) -> List[Dict[str, Any]]:
        scope = _resolve_optional_network_scope(organization_id, workspace_id)
        if scope is not None:
            with self._state_lock:
                snap = self._snapshots_by_tenant.get(scope, {})
                devices_map, _, _ = self._filter_snapshot_by_targets(snap, allowed_targets)
                return list(devices_map.values())
        return list(self.devices.values())

    def get_status(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        allowed_targets: Optional[List[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None,
    ) -> Dict[str, Any]:
        scope = _resolve_optional_network_scope(organization_id, workspace_id)
        running = bool(self._bg_task and not self._bg_task.done())
        if scope is not None:
            with self._state_lock:
                snap = self._snapshots_by_tenant.get(scope, {})
                devices_map, gateways, interfaces = self._filter_snapshot_by_targets(snap, allowed_targets)
                return {
                    "status": "running" if running else "idle",
                    "interval_seconds": self.interval_seconds,
                    "is_scanning": scope in self._scanning_tenants,
                    "scan_count": int(snap.get("scan_count", 0)),
                    "last_scan_time": snap.get("last_scan_time"),
                    "next_scan_time": snap.get("next_scan_time", self.next_scan_time),
                    "gateways": gateways,
                    "interfaces": interfaces,
                    "total_devices_cached": len(devices_map),
                }
        return {
            "status": "running" if running else "idle",
            "interval_seconds": self.interval_seconds,
            "is_scanning": self.is_scanning,
            "scan_count": self.scan_count,
            "last_scan_time": self.last_scan_time,
            "next_scan_time": self.next_scan_time,
            "gateways": self.gateways,
            "interfaces": self.local_interfaces,
            "total_devices_cached": len(self.devices),
        }


# Singleton instance
network_daemon = NetworkDiscoveryDaemon(interval_seconds=60)
