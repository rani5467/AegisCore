from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class WifiScanRequest(BaseModel):
    interface: str = "wlan0"

class FirmwareAnalysisRequest(BaseModel):
    filepath: str


@router.post("/wireless/wifi-scan")
async def wireless_wifi_scan(req: WifiScanRequest):
    from app.services.wireless_iot import run_wifi_scan
    result = await run_wifi_scan(req.interface)
    return {"result": result}


@router.post("/wireless/bt-scan")
async def wireless_bt_scan():
    from app.services.wireless_iot import run_bt_scan
    result = await run_bt_scan()
    return {"result": result}


@router.post("/wireless/firmware-analysis")
async def wireless_firmware_analysis(req: FirmwareAnalysisRequest):
    from app.services.wireless_iot import run_firmware_analysis
    result = await run_firmware_analysis(req.filepath)
    return {"result": result}


@router.get("/wireless/tools")
async def wireless_tools():
    from app.services.wireless_iot import list_wireless_tools
    import json
    result = json.loads(list_wireless_tools())
    return {"tools": result}


@router.get("/wireless/firmware-tools")
async def wireless_firmware_tools():
    from app.services.wireless_iot import FIRMWARE_TOOLS
    return {"tools": FIRMWARE_TOOLS}
