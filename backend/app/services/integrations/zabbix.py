"""Modular Zabbix Network & Device Monitoring Integration.

Designed to be optional / plug-and-play:
If Zabbix Server API is configured (via ENV or runtime config), it queries monitored
hosts, interfaces, triggers, and active problems. If not configured, it operates
gracefully in standalone mode with zero impact on system operations.
"""
from __future__ import annotations

import os
import time
import logging
from typing import Dict, Any, List, Optional
import httpx

logger = logging.getLogger(__name__)


class ZabbixConnector:
    """Connector for Zabbix JSON-RPC API (v5.x, v6.x, v7.x)."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        api_token: Optional[str] = None,
    ):
        base_url = api_url or os.environ.get("ZABBIX_API_URL") or "http://127.0.0.1/zabbix"
        base_url = base_url.rstrip("/")
        if not base_url.endswith("/api_jsonrpc.php"):
            self.api_endpoint = f"{base_url}/api_jsonrpc.php"
        else:
            self.api_endpoint = base_url

        self.user = user or os.environ.get("ZABBIX_API_USER") or "Admin"
        self.password = password or os.environ.get("ZABBIX_API_PASSWORD") or ""
        self.api_token = api_token or os.environ.get("ZABBIX_API_TOKEN") or ""

        self._auth_token: Optional[str] = self.api_token or None
        self._auth_expires: float = 0.0
        self._rpc_id: int = 1

    @property
    def is_configured(self) -> bool:
        return bool(self.api_token or (self.user and self.password))

    async def _jsonrpc_call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Optional[Any]:
        self._rpc_id += 1
        payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params or {},
            "id": self._rpc_id,
        }
        if self._auth_token and method != "user.login":
            payload["auth"] = self._auth_token

        headers = {"Content-Type": "application/json-rpc"}
        # For modern Zabbix with Bearer token:
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"

        try:
            async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
                res = await client.post(self.api_endpoint, json=payload, headers=headers)
                if res.status_code == 200:
                    data = res.json()
                    if "error" in data:
                        logger.debug("Zabbix RPC error on %s: %s", method, data["error"])
                        return None
                    return data.get("result")
        except Exception as e:
            logger.debug("Zabbix request failed (%s): %s", method, e)
        return None

    async def authenticate(self) -> bool:
        if not self.is_configured:
            return False

        if self.api_token:
            self._auth_token = self.api_token
            return True

        if self._auth_token and time.time() < self._auth_expires:
            return True

        result = await self._jsonrpc_call(
            "user.login",
            {"username": self.user, "password": self.password},
        )
        if result and isinstance(result, str):
            self._auth_token = result
            self._auth_expires = time.time() + 900  # 15 minutes
            return True

        return False

    async def get_status(self) -> Dict[str, Any]:
        if not self.is_configured:
            return {
                "name": "Zabbix Supervision",
                "status": "standalone_mode",
                "connected": False,
                "configured": False,
                "message": "Zabbix connector ready. Configure ZABBIX_API_URL / credentials to query enterprise hosts & triggers.",
                "hosts_count": 0,
            }

        is_auth = await self.authenticate()
        return {
            "name": "Zabbix Supervision",
            "status": "connected" if is_auth else "unreachable",
            "connected": is_auth,
            "configured": True,
            "api_endpoint": self.api_endpoint,
            "message": "Connected to Zabbix API" if is_auth else "Zabbix server unreachable or bad credentials.",
        }

    async def fetch_hosts(self) -> List[Dict[str, Any]]:
        """Fetch monitored hosts and interfaces from Zabbix."""
        if not await self.authenticate():
            return []

        result = await self._jsonrpc_call(
            "host.get",
            {
                "output": ["hostid", "host", "name", "status", "available", "error"],
                "selectInterfaces": ["interfaceid", "ip", "dns", "port", "type", "main"],
            },
        )
        if not result or not isinstance(result, list):
            return []

        hosts = []
        for h in result:
            interfaces = h.get("interfaces", [])
            primary_ip = ""
            if interfaces and isinstance(interfaces, list):
                # Pick first main or first ip
                for iface in interfaces:
                    if iface.get("main") in (1, "1") and iface.get("ip"):
                        primary_ip = iface["ip"]
                        break
                if not primary_ip and interfaces:
                    primary_ip = interfaces[0].get("ip", "")

            hosts.append({
                "id": f"zabbix_{h.get('hostid')}",
                "host_id": h.get("hostid"),
                "name": h.get("name") or h.get("host"),
                "ip": primary_ip,
                "status": "online" if str(h.get("available")) == "1" else ("monitored" if str(h.get("status")) == "0" else "offline"),
                "source": "zabbix",
                "error": h.get("error", ""),
                "interfaces": interfaces,
            })
        return hosts

    async def fetch_active_problems(self, limit: int = 25) -> List[Dict[str, Any]]:
        """Fetch active triggers / problems from Zabbix."""
        if not await self.authenticate():
            return []

        result = await self._jsonrpc_call(
            "problem.get",
            {
                "output": "extend",
                "sortfield": ["eventid"],
                "sortorder": "DESC",
                "limit": limit,
            },
        )
        if isinstance(result, list):
            return result
        return []


zabbix_connector = ZabbixConnector()
