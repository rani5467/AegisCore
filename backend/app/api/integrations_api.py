"""Enterprise Integrations (Wazoh SIEM / EDR & Zabbix Supervision) API Endpoints."""
import logging
from typing import Dict, Any
from fastapi import APIRouter, Depends
from app.db import models
from app.api.auth import get_current_user
from app.services.integrations.wazoh import wazoh_connector
from app.services.integrations.zabbix import zabbix_connector

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/integrations", tags=["Enterprise Integrations"])


@router.get("/status")
async def get_integrations_status(
    user: models.User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Get operational status for all enterprise monitoring integrations."""
    wazoh_status = await wazoh_connector.get_status()
    zabbix_status = await zabbix_connector.get_status()
    return {
        "wazoh": wazoh_status,
        "zabbix": zabbix_status,
        "mode": "hybrid",
        "description": "Modular enterprise integrations. System operates natively in standalone mode if unconfigured.",
    }


@router.post("/wazoh/test")
async def test_wazoh_connection(
    user: models.User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Test authentication and connectivity to Wazoh Manager API."""
    ok = await wazoh_connector.authenticate()
    return {
        "connected": ok,
        "message": "Connected to Wazoh Manager API" if ok else "Wazoh Manager unreachable or bad credentials.",
    }


@router.post("/zabbix/test")
async def test_zabbix_connection(
    user: models.User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Test authentication and connectivity to Zabbix API."""
    ok = await zabbix_connector.authenticate()
    return {
        "connected": ok,
        "message": "Connected to Zabbix API" if ok else "Zabbix Server unreachable or bad credentials.",
    }
