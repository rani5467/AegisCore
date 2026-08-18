import json
import asyncio
from datetime import datetime
from typing import List
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from app.core.token_validation import validate_token

router = APIRouter()

CONNECTED_WS: List[WebSocket] = []
_ws_lock = asyncio.Lock()

@router.websocket("/ws/{client_id}")
async def websocket_endpoint(
    websocket: WebSocket,
    client_id: str,
    token: str = Query(default=""),
):
    _token = token
    if not _token and websocket.headers.get("sec-websocket-protocol"):
        _token = websocket.headers["sec-websocket-protocol"].split(",")[0].strip()
    if not _token or not await validate_token(_token):
        await websocket.close(code=4001)
        return
    await websocket.accept()
    async with _ws_lock:
        CONNECTED_WS.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        async with _ws_lock:
            if websocket in CONNECTED_WS:
                CONNECTED_WS.remove(websocket)

async def broadcast(event_type: str, data: dict):
    """Broadcast event to all connected WebSocket clients"""
    msg = json.dumps({"type": event_type, "data": data, "ts": datetime.now().isoformat()})
    dead = []
    async with _ws_lock:
        for ws in CONNECTED_WS:
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            if ws in CONNECTED_WS:
                CONNECTED_WS.remove(ws)

async def nexus_ws_callback(event_type: str, data: dict):
    """Callback for NEXUS Planner to push updates to the UI"""
    await broadcast("nexus_update", {"event": event_type, "data": data})
