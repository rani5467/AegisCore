"""Modular Wazoh SIEM / EDR REST API Integration.

Designed to be optional / plug-and-play:
If Wazoh Manager is configured (via ENV or runtime config), it pulls real agent
telemetry and alerts. If not configured, it operates gracefully in standalone mode.
"""
from __future__ import annotations

import os
import time
import logging
from typing import Dict, Any, List, Optional
import httpx

logger = logging.getLogger(__name__)

class WazohConnector:
    def __init__(self, api_url: Optional[str] = None, user: Optional[str] = None, password: Optional[str] = None):
        self.api_url = (api_url or os.environ.get("WAZOH_API_URL") or "https://127.0.0.1:55000").rstrip("/")
        self.user = user or os.environ.get("WAZOH_API_USER") or "wazoh"
        self.password = password or os.environ.get("WAZOH_API_PASSWORD") or ""
        self._token: Optional[str] = None
        self._token_expires: float = 0.0

    @property
    def is_configured(self) -> bool:
        return bool(self.password and self.user)

    async def authenticate(self) -> bool:
        if not self.is_configured:
            return False
        if self._token and time.time() < self._token_expires:
            return True
        try:
            async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
                res = await client.post(
                    f"{self.api_url}/security/user/authenticate",
                    auth=(self.user, self.password),
                )
                if res.status_code == 200:
                    data = res.json()
                    self._token = data.get("data", {}).get("token")
                    self._token_expires = time.time() + 840  # 14 min cache (15 min token)
                    return True
        except Exception as e:
            logger.debug("Wazoh auth check failed: %s", e)
        return False

    async def get_status(self) -> Dict[str, Any]:
        configured = self.is_configured
        if not configured:
            return {
                "name": "Wazoh SIEM / EDR",
                "status": "standalone_mode",
                "connected": False,
                "configured": False,
                "message": "Wazoh connector ready. Configure WAZOH_API_USER / WAZOH_API_PASSWORD to connect to live cluster.",
                "agents_count": 0,
            }
        is_auth = await self.authenticate()
        return {
            "name": "Wazoh SIEM / EDR",
            "status": "connected" if is_auth else "unreachable",
            "connected": is_auth,
            "configured": True,
            "api_url": self.api_url,
            "message": "Connected to Wazoh cluster" if is_auth else "Wazoh endpoint unreachable or authentication failed.",
        }

    async def fetch_agents(self) -> List[Dict[str, Any]]:
        """Fetch real registered agents from Wazoh."""
        if not await self.authenticate():
            return []
        try:
            async with httpx.AsyncClient(verify=False, timeout=8.0) as client:
                res = await client.get(
                    f"{self.api_url}/agents",
                    headers={"Authorization": f"Bearer {self._token}"},
                    params={"limit": 100, "select": "id,name,ip,status,os,version,lastKeepAlive"},
                )
                if res.status_code == 200:
                    items = res.json().get("data", {}).get("affected_items", [])
                    results = []
                    for it in items:
                        results.append({
                            "id": f"wazoh_{it.get('id')}",
                            "agent_id": it.get("id"),
                            "name": it.get("name"),
                            "ip": it.get("ip"),
                            "status": it.get("status"),
                            "os": it.get("os", {}).get("name", "Unknown OS") if isinstance(it.get("os"), dict) else str(it.get("os") or ""),
                            "version": it.get("version"),
                            "source": "wazoh",
                            "last_seen": it.get("lastKeepAlive"),
                        })
                    return results
        except Exception as e:
            logger.warning("Error fetching Wazoh agents: %s", e)
        return []

    async def fetch_recent_alerts(self, limit: int = 25) -> List[Dict[str, Any]]:
        """Fetch recent alerts from Wazoh."""
        if not await self.authenticate():
            return []
        try:
            async with httpx.AsyncClient(verify=False, timeout=8.0) as client:
                res = await client.get(
                    f"{self.api_url}/alerts",
                    headers={"Authorization": f"Bearer {self._token}"},
                    params={"limit": limit, "sort": "-timestamp"},
                )
                if res.status_code == 200:
                    return res.json().get("data", {}).get("affected_items", [])
        except Exception as e:
            logger.debug("Error fetching Wazoh alerts: %s", e)
        return []

wazoh_connector = WazohConnector()
